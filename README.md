# mtg — پروکسی MTProto تلگرام (نسخه ۲ + پشتیبانی از کانال تبلیغاتی)

فورک آزمایشی از [mtg نسخه ۲](https://github.com/9seconds/mtg) که پشتیبانی از **کانال تبلیغاتی (adtag)** را برگردانده است.

نسخه ۲ رسمی mtg، adtag را کامل حذف کرده بود. این فورک فقط همان قابلیت را از نسخه ۱ به نسخه ۲ پورت کرده و بقیه چیزها دست‌نخورده باقی مانده است: FakeTLS، دامین فرانتینگ، ضد ری‌پلی، Doppelganger و بلاک‌لیست.

> ⚠️ **آزمایشی است.** بخش adtag با پروکسی واقعی تلگرام و یک adtag واقعی تست شده و کانال تبلیغاتی نمایش داده شد، ولی کد آن هنوز آزمایشی محسوب می‌شود.

جزئیات کامل تغییرات در [ADTAG_V2.md](./ADTAG_V2.md) آمده است.

## ویژگی‌ها

- **کانال تبلیغاتی (adtag):** با `adtag` در فایل کانفیگ یا پرچم `--adtag` در `simple-run`
- **FakeTLS و دامین فرانتینگ:** ترافیک شبیه TLS به دامین فرانت (مثلاً `google.com`) دیده می‌شود
- **ضد ری‌پلی و بلاک‌لیست:** محافظت در برابر حمله ری‌پلی و آی‌پی‌های مشکوک
- **Doppelganger:** شبیه‌سازی آماری ترافیک وب‌سایت واقعی
- **زنجیره پروکسی SOCKS5:** امکان عبور ترافیک از تانل‌های دیگر
- **سبک و کم‌مصرف:** مناسب برای هزاران اتصال همزمان

## شروع سریع

### ساخت از روی سورس

```console
git clone https://github.com/sasadii21/mtg-adtag.git
cd mtg-adtag
go build -o mtg .
```

### ساخت سکرت

```console
$ ./mtg generate-secret google.com
7ibaERuTSGPH1RdztfYnN4tnb29nbGUuY29t

$ ./mtg generate-secret --hex google.com
ee473ce5d4958eb5f968c87680a23854a0676f6f676c652e636f6d
```

سکرت باید با بایت `ee` شروع شود و بعد از آن کلید ۱۶ بایتی و نام هاست بیاید. اگر سکرت خام ۱۶ بایتی از `@MTProxybot` دارید، آن را به همین شکل بسازید:

```
ee + کلید ۱۶ بایتی (hex) + google.com
```

### گرفتن adtag

از ربات `@MTProxybot` در تلگرام یک adtag بگیرید. adtag یک رشته hex با ۳۲ کاراکتر (۱۶ بایت) است.

### اجرای ساده (بدون فایل کانفیگ)

```console
./mtg simple-run --adtag <adtag-hex> 0.0.0.0:8443 <secret-hex>
```

### اجرا با فایل کانفیگ

حداقل کانفیگ لازم:

```toml
secret = "ee473ce5d4958eb5f968c87680a23854a0676f6f676c652e636f6d"
bind-to = "0.0.0.0:8443"
adtag = "6f5f360ee8f4b1d7c18e785a353b382f"
```

مرجع کامل همه گزینه‌ها در [`example.config.toml`](./example.config.toml) است.

```console
./mtg run /etc/mtg.toml
```

### بررسی سلامت با doctor

قبل از اجرا، کانفیگ را بررسی کنید:

```console
./mtg doctor /etc/mtg.toml
```

بخش «AdTag» در خروجی doctor نشان می‌دهد adtag درست تنظیم شده است یا نه. ساعت سرور هم باید دقیق باشد (اختلاف با NTP کمتر از ۱ ثانیه).

### اجرا به‌صورت سرویس systemd

```console
$ cat /etc/systemd/system/mtg.service
[Unit]
Description=mtg - MTProto proxy server
After=network.target

[Service]
ExecStart=/usr/local/bin/mtg run /etc/mtg.toml
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target

$ sudo systemctl daemon-reload
$ sudo systemctl enable mtg
$ sudo systemctl start mtg
```

### گرفتن لینک پروکسی

```console
./mtg access /etc/mtg.toml
```

خروجی شامل لینک `https://t.me/proxy?...` است که می‌توانید برای دیگران بفرستید.

## نکته‌ها

- **adtag بدون middle proxy کار نمی‌کند:** وقتی adtag تنظیم شده باشد، mtg به‌جای اتصال مستقیم به دیتاسنترهای تلگرام، از middle proxyهای تلگرام استفاده می‌کند. هر اتصال کلاینت یک اتصال جدا به middle proxy می‌گیرد (مالتی‌پلکس ندارد).
- **سکرت را امن نگه دارید:** هر کسی سکرت را داشته باشد می‌تواند از پروکسی استفاده کند. تغییر سکرت، همه لینک‌های قبلی را از کار می‌اندازد.
- **پورت ۴۴۳ بهتر از ۸۴۴۳ است:** ترافیک روی پورت ۴۴۳ طبیعی‌تر به نظر می‌رسد. برای اینکه هم وب‌سایت واقعی و هم پروکسی روی ۴۴۳ باشند، به پوشه [`contrib/sni-router`](./contrib/sni-router) نگاه کنید.
- **آی‌پی سرور لو نرود:** اگر لینک پروکسی عمومی پخش شود، آی‌پی سرور قابل بلاک شدن است.

## عیب‌یابی

| مشکل | راه‌حل |
|---|---|
| کانال تبلیغاتی نمایش داده نمی‌شود | adtag را چک کنید؛ `doctor` باید بخش AdTag را سبز نشان دهد |
| `time drift` زیاد است | ساعت سرور را با NTP همگام کنید |
| کلاینت وصل نمی‌شود | پورت در فایروال باز باشد؛ سکرت لینک با سکرت کانفیگ یکی باشد |
| `ip was blacklisted` | بلاک‌لیست را در کانفیگ غیرفعال کنید یا لیست باریک‌تری بگذارید |

## قدردانی

بر پایه [mtg](https://github.com/9seconds/mtg) ساخته شده است. تمام زحمت اصلی برای 9seconds است؛ این فورک فقط adtag را برگردانده است.
