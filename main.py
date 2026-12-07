import asyncio
import hashlib
import ipaddress
import logging
import os
import secrets
import socket
import ssl
import string
from urllib.parse import urlparse

import aiohttp
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    Application, CallbackQueryHandler, CommandHandler, ContextTypes,
    MessageHandler, filters,
)
from security_catalog import ITEMS

TOKEN = os.getenv("BOT_TOKEN", "").strip()
ADMIN_IDS = {
    int(x.strip()) for x in os.getenv("ADMIN_IDS", "").split(",")
    if x.strip().isdigit()
}
MAX_FILE_SIZE = 10 * 1024 * 1024
TIMEOUT = aiohttp.ClientTimeout(total=8)
logging.basicConfig(
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    level=logging.INFO,
)
# Prevent HTTP client logs from printing request URLs that may contain bot tokens.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
log = logging.getLogger("Cybersecuritybot")


def menu():
    rows = [
        [InlineKeyboardButton("🌐 فحص DNS", callback_data="dns"),
         InlineKeyboardButton("🔒 فحص SSL", callback_data="ssl")],
        [InlineKeyboardButton("🛡️ ترويسات الحماية", callback_data="headers"),
         InlineKeyboardButton("📍 تحليل IP", callback_data="ip")],
        [InlineKeyboardButton("🔑 قوة كلمة المرور", callback_data="password"),
         InlineKeyboardButton("🎲 توليد كلمة مرور", callback_data="generate")],
        [InlineKeyboardButton("🧾 بصمة ملف SHA-256", callback_data="hash"),
         InlineKeyboardButton("📚 مكتبة Security", callback_data="catalog")],
        [InlineKeyboardButton("📊 تدقيق TLS سريع", callback_data="audit"),
         InlineKeyboardButton("🔎 فحص منافذ أساسي", callback_data="ports")],
        [InlineKeyboardButton("ℹ️ المساعدة", callback_data="help")],
    ]
    return InlineKeyboardMarkup(rows)


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    context.user_data.clear()
    await update.message.reply_text(
        "🛡️ أهلاً بك في Cybersecuritybot\n\n"
        "مساعد توعوي لفحوصات أمنية أساسية ومصرّح بها.\n"
        "اختر أداة من القائمة:",
        reply_markup=menu(),
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "الأدوات المتاحة:\n"
        "• DNS: عرض عناوين النطاق العامة.\n"
        "• SSL: التحقق من شهادة TLS على المنفذ 443.\n"
        "• Headers: مراجعة ترويسات HTTP الأمنية.\n"
        "• IP: تحليل عنوان IP.\n"
        "• Password: تقييم محلي دون تخزين كلمة المرور.\n"
        "• Generate: إنشاء كلمة مرور عشوائية.\n"
        "• SHA-256: حساب بصمة ملف حتى 10MB.\n"
        "• التدقيق السريع: فحص DNS واتصال TLS الأساسي.\n"
        "• فحص المنافذ: اتصال TCP محدود إلى منافذ شائعة فقط، وبإذن صريح.\n"
        "• مكتبة Security: روابط 29 مورداً تعليمياً.\n\n"
        "استخدم الفحوصات فقط على الأنظمة التي تملكها أو لديك إذن بفحصها."
    )


async def id_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(f"Telegram ID: {update.effective_user.id}")


async def admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_user.id not in ADMIN_IDS:
        await update.message.reply_text("هذا الأمر للمشرفين فقط.")
        return
    await update.message.reply_text(
        f"✅ أنت مشرف البوت. عدد المشرفين المضبوطين: {len(ADMIN_IDS)}"
    )


def clean_host(raw: str) -> str:
    raw = raw.strip()
    if not raw or len(raw) > 253:
        raise ValueError("أدخل اسم نطاق صحيحاً.")
    parsed = urlparse(raw if "://" in raw else "//" + raw)
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host or any(c.isspace() for c in host):
        raise ValueError("اسم النطاق غير صالح.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            host.encode("idna")
        except UnicodeError:
            raise ValueError("اسم النطاق غير صالح.")
        if "." not in host:
            raise ValueError("أدخل نطاقاً كاملاً مثل example.com")
        return host
    if not ip.is_global:
        raise ValueError("العناوين الخاصة أو المحلية غير مسموح بفحصها.")
    return host


async def resolve_public(host: str):
    loop = asyncio.get_running_loop()
    try:
        records = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), timeout=5
        )
    except Exception as exc:
        raise ValueError("تعذر حل اسم النطاق عبر DNS.") from exc
    addresses = sorted({item[4][0] for item in records})
    if not addresses:
        raise ValueError("لم يتم العثور على عنوان IP.")
    for address in addresses:
        if not ipaddress.ip_address(address).is_global:
            raise ValueError("النطاق يحل إلى عنوان غير عام؛ تم إيقاف الفحص.")
    return addresses


def password_score(value: str):
    score = 0
    checks = [
        (len(value) >= 12, "12 خانة أو أكثر"),
        (any(c.islower() for c in value), "حروف صغيرة"),
        (any(c.isupper() for c in value), "حروف كبيرة"),
        (any(c.isdigit() for c in value), "أرقام"),
        (any(not c.isalnum() for c in value), "رموز"),
    ]
    score = sum(ok for ok, _ in checks)
    return score, checks


async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    action = context.user_data.get("action")
    if not action:
        await update.message.reply_text("اختر أداة من القائمة:", reply_markup=menu())
        return

    value = update.message.text.strip()
    context.user_data.pop("action", None)

    if action == "ports_auth":
        if value.lower() not in {"نعم", "موافق", "اوافق", "أوافق", "yes"}:
            await update.message.reply_text("لم يتم بدء الفحص. اضغط الأداة مجدداً فقط بعد التأكد من وجود تصريح.")
            return
        context.user_data["action"] = "ports"
        await update.message.reply_text("أرسل النطاق أو عنوان IP العام المصرح لك بفحصه، مثل example.com")
        return

    if action == "password":
        score, checks = password_score(value)
        labels = ["ضعيفة جداً", "ضعيفة", "متوسطة", "جيدة", "قوية", "قوية جداً"]
        result = labels[score]
        await update.message.reply_text(
            f"تقييم تقريبي: {result} ({score}/5)\n" +
            "\n".join(("✅ " if ok else "❌ ") + label for ok, label in checks) +
            "\n\nلم يتم حفظ كلمة المرور أو إرسالها إلى خدمة خارجية."
        )
        return

    if action == "ip":
        try:
            ip = ipaddress.ip_address(value)
            await update.message.reply_text(
                f"العنوان: {ip}\nالإصدار: IPv{ip.version}\n"
                f"عام: {'نعم' if ip.is_global else 'لا'}\n"
                f"خاص: {'نعم' if ip.is_private else 'لا'}\n"
                f"Loopback: {'نعم' if ip.is_loopback else 'لا'}"
            )
        except ValueError:
            await update.message.reply_text("عنوان IP غير صالح.")
        return

    try:
        host = clean_host(value)
        addresses = await resolve_public(host)
        if action == "ports":
            ports = [21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 9200]
            async def probe(port):
                try:
                    _, writer = await asyncio.wait_for(asyncio.open_connection(addresses[0], port), timeout=1.2)
                    writer.close()
                    await writer.wait_closed()
                    try:
                        service = socket.getservbyport(port, "tcp")
                    except OSError:
                        service = "unknown"
                    return (port, service)
                except Exception:
                    return None
            results = await asyncio.gather(*(probe(port) for port in ports))
            opened = [item for item in results if item]
            lines = [f"🟢 {port}/tcp — {service}" for port, service in opened]
            report = "\n".join(lines) if lines else "لم تُكتشف منافذ مفتوحة من القائمة المحدودة."
            await update.message.reply_text(
                f"🔎 نتيجة فحص TCP المحدود: {host}\n"
                f"العناوين: {', '.join(addresses[:4])}\n"
                f"المنافذ المفحوصة: {len(ports)}\n\n{report}\n\n"
                "هذا ليس فحص ثغرات. قد توجد خدمات على منافذ أخرى، والنتيجة لا تثبت الأمان."
            )
        elif action == "audit":
            address = addresses[0]
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(address, 443, ssl=ssl.create_default_context(),
                                             server_hostname=host),
                    timeout=8,
                )
                cert = writer.get_extra_info("ssl_object").getpeercert()
                writer.close()
                await writer.wait_closed()
                await update.message.reply_text(
                    f"📊 تدقيق TLS للنطاق: {host}\n"
                    f"DNS: {', '.join(addresses[:4])}\n"
                    "TLS: اتصال موثّق ناجح\n"
                    f"انتهاء الشهادة: {cert.get('notAfter', 'غير متاح')}\n"
                    "ملاحظة: هذا فحص إعدادات أساسي وليس اختبار اختراق شامل."
                )
            except Exception as exc:
                await update.message.reply_text(
                    f"⚠️ تعذر إكمال تدقيق TLS: {type(exc).__name__}"
                )
        elif action == "dns":
            await update.message.reply_text(
                f"نتائج DNS للنطاق {host}:\n" + "\n".join(addresses)
            )
        elif action == "ssl":
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, 443, ssl=ssl.create_default_context(),
                                             server_hostname=host),
                    timeout=8,
                )
                cert = writer.get_extra_info("ssl_object").getpeercert()
                writer.close()
                await writer.wait_closed()
                subject = dict(x[0] for x in cert.get("subject", []))
                await update.message.reply_text(
                    f"✅ اتصال TLS ناجح مع {host}:443\n"
                    f"الجهة: {subject.get('commonName', 'غير متاح')}\n"
                    f"انتهاء الشهادة: {cert.get('notAfter', 'غير متاح')}"
                )
            except Exception as exc:
                await update.message.reply_text(f"تعذر التحقق من TLS: {type(exc).__name__}")
        elif action == "headers":
            url = "https://" + host
            try:
                connector = aiohttp.TCPConnector(ssl=True)
                async with aiohttp.ClientSession(timeout=TIMEOUT, connector=connector) as session:
                    async with session.get(url, allow_redirects=False) as response:
                        headers = response.headers
                        wanted = [
                            "Strict-Transport-Security", "Content-Security-Policy",
                            "X-Content-Type-Options", "X-Frame-Options",
                            "Referrer-Policy", "Permissions-Policy",
                        ]
                        lines = [
                            ("✅ " if h in headers else "⚠️ ") + h + ": " +
                            (headers.get(h, "غير موجود")[:180])
                            for h in wanted
                        ]
                        await update.message.reply_text(
                            f"HTTP {response.status} — {host}\n" + "\n".join(lines)
                        )
            except Exception as exc:
                await update.message.reply_text(f"تعذر فحص الترويسات: {type(exc).__name__}")
    except ValueError as exc:
        await update.message.reply_text(str(exc))


async def callbacks(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    action = query.data
    if action == "catalog":
        keyboard = [[InlineKeyboardButton(item["name"], url=item["url"])] for item in ITEMS]
        descriptions = "\n".join(
            f"• {item['name']}: {item['description']}" for item in ITEMS
        )
        await query.message.reply_text(
            "📚 مكتبة موارد Security (29 مورداً)\n\n"
            "هذه مستودعات تعليمية ومرجعية، وليست كلها أدوات قابلة للتشغيل داخل البوت.\n\n"
            + descriptions
            + "\n\nاضغط الأزرار لفتح المستودعات. استخدم الموارد الهجومية في مختبرات مصرح بها فقط.",
            reply_markup=InlineKeyboardMarkup(keyboard),
            disable_web_page_preview=True,
        )
    elif action == "help":
        await query.message.reply_text(
            "افحص فقط الأنظمة التي تملكها أو لديك إذن بفحصها. "
            "لا يتضمن البوت استغلال ثغرات أو تخمين كلمات مرور."
        )
    elif action == "ports":
        context.user_data["action"] = "ports_auth"
        await query.message.reply_text(
            "⚠️ هذا الفحص يختبر اتصال TCP إلى 16 منفذاً شائعاً فقط.\n"
            "استخدمه حصراً على خادم تملكه أو لديك تصريح صريح بفحصه.\n\n"
            "إذا كنت مخولاً، أرسل كلمة: موافق"
        )
    elif action == "generate":
        alphabet = string.ascii_letters + string.digits + "!@#$%_-+="
        password = "".join(secrets.choice(alphabet) for _ in range(22))
        await query.message.reply_text(
            f"كلمة مرور عشوائية (22 خانة):\n<code>{password}</code>",
            parse_mode="HTML",
        )
    elif action == "hash":
        context.user_data["action"] = "hash"
        await query.message.reply_text("أرسل الملف الذي تريد حساب بصمته (حد أقصى 10MB).")
    else:
        context.user_data["action"] = action
        prompts = {
            "dns": "أرسل اسم النطاق مثل example.com",
            "ssl": "أرسل النطاق لفحص شهادة TLS",
            "headers": "أرسل النطاق لمراجعة ترويسات HTTP",
            "ip": "أرسل عنوان IP لتحليله",
            "password": "أرسل كلمة مرور تجريبية لتقييمها محلياً. لا ترسل كلمة مرورك الحقيقية.",
            "audit": "أرسل نطاقاً تملكه أو لديك إذن بفحصه لإجراء تدقيق DNS وTLS أساسي.",
        }
        await query.message.reply_text(prompts.get(action, "أرسل القيمة المطلوبة."))


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if context.user_data.get("action") != "hash":
        return
    context.user_data.pop("action", None)
    doc = update.message.document
    if doc.file_size and doc.file_size > MAX_FILE_SIZE:
        await update.message.reply_text("حجم الملف يتجاوز الحد المسموح (10MB).")
        return
    tg_file = await context.bot.get_file(doc.file_id)
    data = await tg_file.download_as_bytearray()
    if len(data) > MAX_FILE_SIZE:
        await update.message.reply_text("حجم الملف يتجاوز الحد المسموح (10MB).")
        return
    digest = hashlib.sha256(data).hexdigest()
    await update.message.reply_text(
        f"اسم الملف: {doc.file_name or 'غير معروف'}\n"
        f"الحجم: {len(data)} bytes\nSHA-256:\n<code>{digest}</code>",
        parse_mode="HTML",
    )


async def error_handler(update: object, context: ContextTypes.DEFAULT_TYPE):
    log.exception("Unhandled error", exc_info=context.error)


def main():
    if not TOKEN:
        raise RuntimeError("يرجى ضبط متغير البيئة BOT_TOKEN.")
    app = Application.builder().token(TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(CommandHandler("id", id_command))
    app.add_handler(CommandHandler("admin", admin_command))
    app.add_handler(CallbackQueryHandler(callbacks))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))
    app.add_error_handler(error_handler)
    log.info("Cybersecuritybot is running")
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
