# OSAID-X

أداة فحص أمني بواجهة نصية (TUI) خدامة فـ **Termux** على الأندرويد. مكتوبة بـ Python 3، بلا حتى مكتبة خارجية.

![القائمة الرئيسية](shots/01-menu.png)

---

## ⚠ قاعدة واحدة

**خدام بها غير على الأجهزة والشبكات اللي ديالك نتا.**

كلشي فهاد الأداة قراءة وفحص: ما كاين حتى استغلال ثغرات، ما كاين حتى سرقة كلمات السر، وما كاين حتى تحكم فجهاز آخر.

---

## شنو كتدير

| # | الأداة | الوصف |
|---|--------|--------|
| 1 | معلومات IP / DNS / whois | كتحل النطاق ولا IP، كتشوف العناوين والاسم المعكوس، وكتقرا WHOIS العمومي (IANA ← السيرفر المختص، ARIN للأرقام). |
| 2 | فحص البورتات | كتشوف أشمن بورت مفتوح على عنوان ديالك. كيستعمل `nmap` إلا كان مثبت، وإلا فحص TCP connect داخلي. قبل ما يبدا على شي عنوان ماشي `127.0.0.1` كيسول «واش هادا ديالك؟». |
| 3 | فحص الشبكة المحلية | كيجيب IP ديالك، كيقرا جدول ARP، وكيجرب /24 باش يسرد الأجهزة اللي فواي فاي ديالك (IP + MAC). |
| 4 | EXIF من صورة | كيقرا Make / Model / DateTime / GPS من صورة فالهاتف، وكيعطي رابط الخريطة إلا كانت فيها إحداثيات. |
| 5 | OSINT على يوزر / رقم | كيشوف واش يوزر كاين فـ GitHub / GitLab / Reddit / Telegram، وكيفكك صيغة الرقم (E164 + الدولة). ما كيقلبش فحسابات الناس. |
| 6 | سجل الأوامر | كل عملية كتتسجل فـ `~/.osaid_x_log.jsonl`، كيبين آخر العمليات، وكيقدر يمسحهم. |
| 7 | فحص أمان موقع | كتكتب URL وكيعطيك نقطة من 100: HTTPS، شهادة SSL وصلاحيتها، الهيدرات الأمنية (HSTS، CSP، X-Frame-Options، X-Content-Type-Options، Referrer-Policy)، البورتات، و robots.txt / sitemap.xml — مع سطر إصلاح لكل حاجة ناقصة. |
| 8 | تصدير تقرير | كيكتب نتائج الجلسة فملف HTML نضيف بنفس ستايل الواجهة (كحل وأخضر)، تقدر تحلو فالمتصفح ولا تصيفطو لأي واحد. |

![فحص البورتات](shots/02-portscan.png)

![فحص الشبكة المحلية](shots/03-lan.png)

![فحص أمان موقع](shots/04-site-check.png)

---

## التنصيب فـ Termux

```bash
pkg update -y && pkg install python -y && termux-setup-storage
```

من بعد حمّل `osaid_x.py` للمجلد اللي بغيت، ودخل ليه وشعلو:

```bash
cd ~ && python osaid_x.py
```

اختياري: إلا بغيتي فحص بورتات بـ nmap:

```bash
pkg install nmap -y
```

الأداة كتخدم بلا nmap، غير بالفحص الداخلي.

### اختبار سريع

```bash
python osaid_x.py --selftest
```

كيدير اختبار على كل جزء (القائمة، الجداول، السجل، فحص البورتات، DNS، WHOIS، قارئ EXIF، تحليل الرقم، OSINT) وكيقول ليك PASS ولا FAIL.

---

## Requirements

- Python 3.7+
- Termux on Android (or any Linux terminal)
- No third-party packages
- `nmap` optional
- Internet needed for WHOIS and the OSINT item

---

# OSAID-X (English)

A terminal security toolkit for **Termux** on Android. Pure Python 3, no third-party packages.

**One rule: use it only on devices and networks you own.** Everything here is read-only recon: no exploits, no credential theft, no remote control.

### What it does

1. **IP / DNS / WHOIS** — resolve a domain or IP, show addresses and reverse name, read the public WHOIS record.
2. **Port scan** — list open ports on a host you own. Uses `nmap` when installed, otherwise a built-in TCP connect scan. Any target other than localhost asks you to confirm it is yours first.
3. **Local network scan** — your interface IP, the ARP table, and a /24 sweep listing the devices on your Wi-Fi with their MAC addresses.
4. **EXIF from image** — camera make/model, timestamps and GPS coordinates from your own photos, with a map link when coordinates exist.
5. **OSINT username / phone** — public presence of a username on GitHub, GitLab, Reddit and Telegram; phone number format and country. It does not look up other people's accounts.
6. **Command log** — every action is written to `~/.osaid_x_log.jsonl`, viewable and clearable from the menu.
7. **Website security check** — type a URL and get a score out of 100: HTTPS and TLS, certificate validity and days left, the five security headers, what port 80 does, and whether `robots.txt` / `sitemap.xml` exist. Every missing item comes with the exact header or file to add.
8. **Export report** — writes this session's results to a self-contained dark HTML file, ready to open in a browser or send to anyone.

### Install

```bash
pkg update -y && pkg install python -y && termux-setup-storage
cd ~ && python osaid_x.py
```

Optional: `pkg install nmap -y`

### Notes

- Interface is English on purpose: Termux does not shape Arabic correctly in the terminal.
- 80-column friendly, 256-color, black and green.
- Tested with `python osaid_x.py --selftest` on Python 3.10 (12 checks, all green).
- The website check is read-only: one HTTPS request, a certificate read, a port 80 probe and two file lookups. It changes nothing on the site.

---

Made by osaid.
