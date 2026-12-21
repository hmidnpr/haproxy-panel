<div dir="rtl" align="center">

# مدیریت هوشمند HAProxy (`haproxy-panel`)

**داشبورد وب دوزبانه (فارسی/انگلیسی) بدون وابستگی به CDN و ابزار CLI برای مدیریت HAProxy — همراه با مرکز خطاها و عیب‌یابی، Failover و تست سرعت واقعی تانل‌ها.**

[![Version](https://img.shields.io/badge/version-v2.1.0-2563eb.svg)](https://github.com/hmidnpr/haproxy-panel/releases)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20systemd-0f766e.svg)]()
[![Core](https://img.shields.io/badge/core-HAProxy%20%7C%20Python%20stdlib-4f46e5.svg)]()
[![UI](https://img.shields.io/badge/UI-Zero--CDN%20%7C%20Dark%20Mode-1e293b.svg)]()

[English](README.md) · [نسخه فارسی](README_FA.md)

</div>

<div dir="rtl">

---

## معرفی

پروژه **HAProxy Smart Manager** راه‌اندازی، مانیتورینگ، عیب‌یابی و تنظیم سرورهای **HAProxy** را از طریق یک داشبورد وب تیره و مدرن و منوی تعاملی ترمینال (`haproxy-panel`) ساده می‌کند.

در نسخه **v2.1.0** رابط کاربری به‌صورت کامل و **بدون وابستگی به CDN خارجی** بازطراحی شده (لود سریع حتی روی اینترنت محدود)، بخش **خطاها و عیب‌یابی** اضافه شده و اسکریپت آپدیت به **بکاپ زمان‌دار و Rollback خودکار** مجهز شده است.

---

## تصاویر پنل

> *این تصاویر پیش‌نمایش UI با داده‌های نمونه و IPهای مستندسازی (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) هستند.*

### داشبورد اصلی
</div>

![HAProxy Smart Manager — Dashboard](assets/dashboard.jpg)

<div dir="rtl">

### مرکز خطاها و عیب‌یابی
</div>

![HAProxy Smart Manager — Errors & Diagnostics](assets/errors.jpg)

<div dir="rtl">

### تانل‌ها و مسیرها
</div>

![HAProxy Smart Manager — Tunnels & Routes](assets/tunnels.jpg)

<div dir="rtl">

### تست سرعت واقعی تانل‌ها
</div>

![HAProxy Smart Manager — Speed Test](assets/speedtest.jpg)

<div dir="rtl">

---

## امکانات اصلی

- **مرکز خطاها و عیب‌یابی (`GET /api/errors`):** خواندن دینامیک خروجی `show stat` (بر اساس نام ستون CSV)، نمایش خروجی خام `show errors`، تست سینتکس `haproxy -c -f`، تحلیل ریشه‌ای دوزبانه با پیشنهاد رفع و شمارش کدهای قطع اتصال **HTTP** (۴کاراکتری مثل `sC--`) و **TCP** (۲کاراکتری مثل `sC`, `CD`, `SD`, `sH`, `cD`, `sQ`, `LR`, `PR`) از `journalctl -u haproxy`.
- **مسیرها و Failover:** مدیریت `weight`، سرور پشتیبان (`backup`)، نرمال‌سازی بازه بررسی سلامت (`inter`) و پشتیبانی از **Proxy Protocol (`send-proxy`)**.
- **تست سرعت واقعی تانل‌ها:** اندازه‌گیری دانلود، آپلود (به‌صورت استریم با `http.client` و مصرف رم ثابت)، پینگ و جیتر روی سرور مقصد (پورت پیش‌فرض `9099`) همراه با امتیازدهی خودکار مسیر.
- **رابط کاربری بدون CDN:** نمودار زنده با HTML5 Canvas و آیکون‌های SVG داخلی با پشتیبانی کامل از RTL فارسی و LTR انگلیسی.
- **امنیت و عملیات:** احراز هویت با کوکی `hp_sess` (۲۴ ساعته)، قفل **Brute-Force** (۵ تلاش ناموفق ← ۶۰ ثانیه)، **مسیر مخفی**، **IP Whitelist**، محدودیت اتصال هر IP (`stick-table`)، ویرایش کانفیگ خام همراه با بکاپ، دانلود و بازیابی `config.json`، هشدار تلگرام و منوی ترمینال **`haproxy-panel`**.

---

## نصب سریع

### ۱. سرور اصلی
</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/install.sh)
```

<div dir="rtl">

### ۲. سرور مقصد (ایجنت تست سرعت — پورت `9099`)
</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/agent.sh)
```

<div dir="rtl">

---

## به‌روزرسانی و Rollback

فایل `config.json` را حفظ می‌کند، در `/opt/haproxy-panel-backups/` بکاپ می‌گیرد (۵ بکاپ آخر نگهداری می‌شود)، قبل از جایگزینی سینتکس را بررسی می‌کند و اگر سرویس بالا نیاید به‌صورت خودکار به نسخه قبل برمی‌گردد:

</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/update.sh)
```

<div dir="rtl">

پس از آپدیت، در مرورگر **`Ctrl + Shift + R`** بزنید.

**بازگشت دستی در صورت نیاز:**
</div>

```bash
ls -lt /opt/haproxy-panel-backups/
cp -a /opt/haproxy-panel-backups/backup_<TIMESTAMP>/app.py /opt/haproxy-panel/app.py
cp -a /opt/haproxy-panel-backups/backup_<TIMESTAMP>/index.html /opt/haproxy-panel/index.html
systemctl restart haproxy-panel.service
```

<div dir="rtl">

---

## منوی CLI و حذف
</div>

```bash
haproxy-panel
bash <(curl -fsSL https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/uninstall.sh)
```

<div dir="rtl">

---

## عیب‌یابی سریع

- **`Admin Socket: MISSING`:** این خط را در بخش `global` فایل `/etc/haproxy/haproxy.cfg` اضافه کنید و HAProxy را reload نمایید:
</div>

```haproxy
stats socket /run/haproxy/admin.sock mode 660 level admin
```

<div dir="rtl">

- **نمایش قالب قدیمی پس از آپدیت:** **`Ctrl + Shift + R`** بزنید یا در پنجره ناشناس باز کنید.
- **عدم اتصال تست سرعت:** فعال بودن `agent.sh` و باز بودن پورت **`9099`** روی فایروال مقصد را بررسی کنید.
- **محدود کردن دسترسی:** پورت‌های **`8090`** و **`9099`** را با فایروال یا **IP Whitelist** محدود کنید و در اینترنت عمومی از **HTTPS** استفاده کنید.

</div>
