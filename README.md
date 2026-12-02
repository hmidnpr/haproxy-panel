# HAProxy Smart Manager & Monitor 🚀

یک داشبورد سبک، مدرن (Dark Mode) و فارسی برای مدیریت و مانیتورینگ لحظه‌ای **HAProxy** روی سرورهای لینوکس.

### ✨ امکانات کلیدی
* **مانیتورینگ زنده منابع:** نمایش مصرف CPU، RAM، سرعت لحظه‌ای دانلود/آپلود و تعداد کل کاربران آنلاین.
* **مدیریت گرافیکی پورت‌ها (Inbounds):** افزودن و حذف پورت‌های ورودی با انتخاب الگوریتم توزیع بار (`Failover`، `RoundRobin`، `LeastConn`).
* **مدیریت مسیرهای مقصد (Backends):** افزودن سرورهای اصلی (`Primary`) و پشتیبان (`Backup`)، تعیین سقف کاربران (`maxconn`) و توقف یا فعال‌سازی آنی هر تانل با یک کلیک.
* **بهینه‌سازی خودکار کرنل:** فعال‌سازی خودکار **TCP BBR** و افزایش محدودیت فایل‌های باز (`LimitNOFILE=65535`) هنگام نصب.
* **ایمنی در اعمال تغییرات:** تست خودکار کانفیگ با `haproxy -c` و بکاپ‌گیری قبل از ریلود سرویس.

---

### 📥 نصب سریع (تک‌خطی)

دستور زیر را در ترمینال سرور (Ubuntu / Debian) اجرا کنید:

```bash
bash <(curl -Ls [https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/install.sh](https://raw.githubusercontent.com/hmidnpr/haproxy-panel/main/install.sh))
