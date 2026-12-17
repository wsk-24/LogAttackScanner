# Log Attack Scanner

**Portable Windows tool that scans web server logs (IIS / Apache / Nginx) for attacks, with explanations in Thai and English. No install, fully offline.**

โปรแกรม Windows แบบ portable สำหรับตรวจหาการโจมตีจาก log ของ Web Server (IIS / Apache / Nginx) พร้อมคำอธิบายภาษาไทยและอังกฤษ ไม่ต้องติดตั้ง ทำงาน offline ทั้งหมด

![Summary (English)](docs/screenshots/en-summary.png)

[ภาษาไทย](#ภาษาไทย) · [English](#english)

---

## ภาษาไทย

### จุดเด่น
- **ไฟล์ exe เดียว (~130 KB)** ไม่ต้องติดตั้ง ใช้ .NET Framework 4.x ที่มีใน Windows 10/11 อยู่แล้ว
- **ทำงาน offline** ไม่ส่งข้อมูล log ออกนอกเครื่อง
- **ตรวจจับ 23 ประเภท** ทั้งจาก pattern ใน URL/User-Agent และจากพฤติกรรมของ IP
- **ประเมินผลจาก HTTP status** บอกว่าการโจมตีครั้งไหน "อาจสำเร็จ" (server ตอบ 2xx) และครั้งไหนล้มเหลว
- **อธิบายทุกรายการ** ว่าคืออะไร ผลกระทบถ้าสำเร็จ และวิธีป้องกัน/แก้ไข สลับไทย/อังกฤษได้ทันที
- ส่งออกรายงาน **HTML** (ส่งต่อทีม) และ **CSV** (เปิดใน Excel)
- **สแกนหลายไฟล์พร้อมกัน** เลือกหลายไฟล์ เลือกทั้งโฟลเดอร์ (รวมโฟลเดอร์ย่อย เช่น `W3SVC1`, `W3SVC2`) หรือลากมาวางทีละหลายไฟล์ก็ได้ ผสม IIS กับ Apache/Nginx ในการสแกนเดียวได้ และรายงานมีสรุปแยกรายไฟล์
- วิเคราะห์พฤติกรรมของ IP ข้ามไฟล์ เช่น brute force ที่คร่อมวัน/คร่อมไฟล์ก็ยังตรวจพบ
- อ่าน log ขนาดใหญ่แบบ streaming และเปิดไฟล์ที่ IIS กำลังเขียนอยู่ได้

### วิธีใช้
1. ดับเบิลคลิก `LogAttackScanner.exe`
2. กด **เปิดไฟล์ Log** หรือ **เปิดโฟลเดอร์** (รวมโฟลเดอร์ย่อย) หรือลากไฟล์/โฟลเดอร์มาวางที่หน้าต่าง
3. กด **สแกน**
4. ดูผลใน 4 แท็บ:
   - **สรุปผล:** ภาพรวม ประเภทการโจมตี รายการที่อาจสำเร็จ และ IP ที่น่าสงสัย
   - **รายการที่พบ:** กรองตามระดับ/ประเภท/ผลลัพธ์/IP/URL คลิกแถวเพื่อดูคำอธิบายและบรรทัด log ดิบ
   - **IP:** สถิติราย IP ดับเบิลคลิกเพื่อดูทุกรายการของ IP นั้น
   - **คู่มือการโจมตี:** คำอธิบายการโจมตีทุกประเภท

ลองใช้ได้ทันทีกับไฟล์ตัวอย่าง [`samples/u_ex261215.log`](samples/u_ex261215.log) (ข้อมูลสมมติทั้งหมด)

| สรุปผล | รายการที่พบ |
|---|---|
| ![สรุปผล](docs/screenshots/th-summary.png) | ![รายการที่พบ](docs/screenshots/th-findings.png) |
| **IP** | **คู่มือการโจมตี** |
| ![IP](docs/screenshots/th-ips.png) | ![คู่มือ](docs/screenshots/th-guide.png) |

### การอ่านผลลัพธ์
| ผลลัพธ์ | ความหมาย |
|---|---|
| **อาจสำเร็จ (2xx)** | server รับ request ไว้ ต้องตรวจต่อว่าได้ผลจริงหรือไม่ |
| Server error (5xx) | payload อาจไปถึงโค้ดหรือฐานข้อมูลแล้ว ควรตรวจ |
| Redirect (3xx) | ตรวจปลายทางที่ redirect ไป |
| ถูกบล็อก (401/403) / ล้มเหลว (4xx) | การโจมตีไม่สำเร็จ |

### ข้อจำกัด
- log ไม่บันทึก POST body การโจมตีที่ส่งมาใน body จะตรวจไม่พบ
- ตรวจด้วย pattern จึงอาจมีผลบวกลวง (false positive) ควรดูบรรทัดดิบประกอบ
- เวลาใน IIS log เป็น UTC (เวลาไทย = UTC+7)
- ถ้ามี reverse proxy/load balancer อยู่ด้านหน้า `c-ip` อาจเป็น IP ของ proxy

---

## English

### Features
- **Single ~130 KB exe**, no installation; uses the .NET Framework 4.x built into Windows 10/11
- **Fully offline**: log data never leaves your machine
- **23 detection types**, from URL/User-Agent patterns and per-IP behaviour
- **Outcome from HTTP status**: flags attacks that *possibly succeeded* (2xx) vs. failed
- **Every finding explained**: what it is, impact if successful, and how to fix it; switch Thai/English instantly
- Export **HTML** reports and **CSV**
- **Multi-file scanning**: select many files, a whole folder (recursive, e.g. all `W3SVC*` sites) or drop several at once; IIS and Apache/Nginx can be mixed in one scan, with a per-file breakdown in the report
- Per-IP behaviour is analysed across files, so brute force spanning days/files is still caught
- Streams large logs and can read files IIS is still writing

### Usage
1. Run `LogAttackScanner.exe`
2. Click **Open log files** / **Open folder** (recursive), or drag files/folders onto the window
3. Click **Scan**
4. Browse **Summary**, **Findings** (click a row for details), **IPs** (double-click to drill down) and **Attack guide**

Try it with the fictional sample [`samples/u_ex261215.log`](samples/u_ex261215.log).

| Findings | IPs |
|---|---|
| ![Findings](docs/screenshots/en-findings.png) | ![IPs](docs/screenshots/en-ips.png) |

### Detections
| Severity | Types |
|---|---|
| Critical | ASP.NET cookieless bypass / .NET code injection, Command/code injection (RCE), Log4Shell, Shellshock, Web shell / backdoor access |
| High | SQL injection, Path traversal / LFI, Known CVE exploits (Exchange, Telerik, Struts, ThinkPHP, PHPUnit, WebLogic, F5, Fortinet…), RFI / SSRF, XSS, Brute force *(behaviour)* |
| Medium | Vulnerability scanner tools, Sensitive file / config / backup probing, XXE, CRLF injection, Encoding evasion, Sensitive data in URL (PII/credentials), Directory enumeration *(behaviour)*, High request rate / DoS *(behaviour)* |
| Low | Admin panel / CMS probing, Unusual HTTP methods, Open redirect |
| Info | Automated scripts / internet scanners |

### Supported log formats
- IIS W3C (fields read from the `#Fields:` header; tolerates raw spaces inside `cs-uri-stem`)
- Apache / Nginx Common & Combined

### Command line
```powershell
LogAttackScanner.exe --report [--en] report.html C:\inetpub\logs\LogFiles
LogAttackScanner.exe --report report.html u_ex261215.log u_ex261216.log D:\nginx\access.log
```
Writes one HTML report for any number of files and/or folders (`*.log`, `*.txt`, recursive). Exit code `1` means high-severity attacks were answered with 2xx; `0` means none. Handy for a daily Scheduled Task.

GUI options: `LogAttackScanner.exe [--en] [--tab N] <files or folders>` opens and scans immediately.

### Build
```powershell
.\build.bat
```
Uses `csc.exe` from the .NET Framework that ships with Windows, so no SDK or Visual Studio is needed. All code is in [`LogAttackScanner.cs`](LogAttackScanner.cs).

### Limitations
Logs do not contain POST bodies, so attacks sent in the body are invisible. Pattern matching can produce false positives; always review the raw line. IIS log times are UTC.
