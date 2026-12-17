// Log Attack Scanner - portable web server log attack detector (IIS W3C / Apache / Nginx)
// Build: build.bat  (uses csc.exe from .NET Framework 4.x that ships with Windows)
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("Log Attack Scanner")]
[assembly: AssemblyProduct("Log Attack Scanner")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace LogAttackScanner
{
    public enum Sev { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 }
    public enum Outcome { NA, Success, Redirect, Blocked, Failed, ServerError }
    public enum Target { Url, UrlAndHeaders, UserAgent, Method, RawUrl, Behavior }

    // ------------------------------------------------------------------ language
    public static class L
    {
        public static bool TH = true;
        public static string T(string th, string en) { return TH ? th : en; }

        public static string SevName(Sev s)
        {
            switch (s)
            {
                case Sev.Critical: return T("วิกฤต", "Critical");
                case Sev.High: return T("สูง", "High");
                case Sev.Medium: return T("กลาง", "Medium");
                case Sev.Low: return T("ต่ำ", "Low");
                default: return T("ข้อมูล", "Info");
            }
        }

        public static string OutName(Outcome o)
        {
            switch (o)
            {
                case Outcome.Success: return T("อาจสำเร็จ (2xx)", "Possibly succeeded (2xx)");
                case Outcome.Redirect: return T("Redirect (3xx)", "Redirected (3xx)");
                case Outcome.Blocked: return T("ถูกบล็อก (401/403)", "Blocked (401/403)");
                case Outcome.Failed: return T("ล้มเหลว (4xx)", "Failed (4xx)");
                case Outcome.ServerError: return T("Server error (5xx)", "Server error (5xx)");
                default: return "-";
            }
        }

        public static string OutExplain(Outcome o)
        {
            switch (o)
            {
                case Outcome.Success: return T("server ตอบ 2xx คือรับ request ไว้ ต้องตรวจต่อว่าการโจมตีได้ผลจริงหรือไม่ (2xx ไม่ได้แปลว่าสำเร็จเสมอ)",
                    "Server answered 2xx, so the request was accepted. Verify whether the attack actually worked (2xx does not always mean success).");
                case Outcome.Redirect: return T("server ส่ง redirect ให้ตรวจว่าปลายทางคือหน้าอะไร", "Server redirected. Check where it redirected to.");
                case Outcome.Blocked: return T("server ปฏิเสธสิทธิ์หรือบล็อกไว้ การโจมตีไม่สำเร็จ", "Server denied/blocked the request. The attack did not succeed.");
                case Outcome.Failed: return T("ไม่พบหน้า/ไฟล์ หรือ request ไม่ถูกต้อง การโจมตีไม่สำเร็จ", "Not found or bad request. The attack did not succeed.");
                case Outcome.ServerError: return T("server error อาจแปลว่า payload ไปถึงโค้ดหรือฐานข้อมูลแล้ว ควรตรวจ endpoint นี้",
                    "Server error may mean the payload reached code or the database. Investigate this endpoint.");
                default: return T("ไม่ประเมินผลลัพธ์ (เป็นพฤติกรรมหรือข้อมูลประกอบ)", "Not evaluated (behavioural or informational finding).");
            }
        }

        public static Color SevColor(Sev s)
        {
            switch (s)
            {
                case Sev.Critical: return Color.FromArgb(201, 42, 42);
                case Sev.High: return Color.FromArgb(247, 103, 7);
                case Sev.Medium: return Color.FromArgb(252, 196, 25);
                case Sev.Low: return Color.FromArgb(165, 216, 255);
                default: return Color.FromArgb(233, 236, 239);
            }
        }

        public static Color SevFore(Sev s)
        {
            return (s == Sev.Critical || s == Sev.High) ? Color.White : Color.Black;
        }
    }

    // ------------------------------------------------------------------ rules
    public class Rule
    {
        public string Id;
        public Sev Severity;
        public Target Target;
        public Regex Rx;
        public bool OutcomeRelevant = true;
        public string NameTH, NameEN, DescTH, DescEN, ImpactTH, ImpactEN, FixTH, FixEN;
        public string Name { get { return L.T(NameTH, NameEN); } }
        public string Desc { get { return L.T(DescTH, DescEN); } }
        public string Impact { get { return L.T(ImpactTH, ImpactEN); } }
        public string Fix { get { return L.T(FixTH, FixEN); } }
    }

    public static class RuleBook
    {
        public static readonly List<Rule> All = new List<Rule>();
        public static Rule BruteForce, Enumeration, Flood, Pii;
        public static readonly Regex LoginRx = new Regex(@"login|logon|signin|sign-in|sign_in|auth|wp-login|xmlrpc|/token|session|password",
            RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

        const RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant;

        static Rule Add(string id, Sev sev, Target t, string rx,
            string nTH, string nEN, string dTH, string dEN, string iTH, string iEN, string fTH, string fEN)
        {
            var r = new Rule();
            r.Id = id; r.Severity = sev; r.Target = t;
            r.Rx = rx == null ? null : new Regex(rx, O);
            r.NameTH = nTH; r.NameEN = nEN; r.DescTH = dTH; r.DescEN = dEN;
            r.ImpactTH = iTH; r.ImpactEN = iEN; r.FixTH = fTH; r.FixEN = fEN;
            All.Add(r);
            return r;
        }

        const string RceImpTH = "รันคำสั่ง/โค้ดบน server ได้ (Remote Code Execution) ยึดเครื่อง ขโมยข้อมูลและรหัสผ่านฐานข้อมูล ฝัง webshell/backdoor เข้ารหัสเรียกค่าไถ่ และใช้เป็นฐานโจมตีเครือข่ายภายใน";
        const string RceImpEN = "Remote Code Execution: full server takeover, theft of data and database credentials, web shell/backdoor implant, ransomware, and pivoting into the internal network.";

        static RuleBook()
        {
            Add("ASPNET_INJ", Sev.Critical, Target.Url,
                @"/\([A-Za-z]\([^)/]*\)\)/[\s\S]*(\.\.|#If|\bSub\b|HttpContext|WinSxS)|#If\b[\s\S]*End\s+Sub|Shared\s+Sub\s+New|HttpContext\.Current|aspnet_webadmin|System\.Environment\.|System\.Diagnostics\.Process",
                "ASP.NET Cookieless / ฝังโค้ด .NET", "ASP.NET Cookieless Bypass / .NET Code Injection",
                "ใช้รูปแบบ cookieless session ของ ASP.NET เช่น /(X(A))/ เพื่อหลบการตรวจ path ของ IIS ร่วมกับ path traversal ไปยังไฟล์ .aspx ของระบบ และฝังโค้ด VB.NET/C# ไว้ใน URL เพื่อให้ server compile และรันโค้ดนั้น",
                "Uses ASP.NET cookieless session syntax such as /(X(A))/ to bypass IIS path checks, combined with path traversal to system .aspx files and VB.NET/C# code embedded in the URL, so the server compiles and runs it.",
                RceImpTH, RceImpEN,
                "ถอด ASP.NET ออกจาก IIS ถ้าไม่ได้ใช้ • อัปเดต Windows/.NET ล่าสุด • เปิด IIS Request Filtering บล็อก '..' และ '(X(' • ตั้ง App Pool เป็น ApplicationPoolIdentity • block IP ที่ firewall/WAF",
                "Remove the ASP.NET role from IIS if unused • Apply the latest Windows/.NET updates • Use IIS Request Filtering to deny '..' and '(X(' • Run App Pools as ApplicationPoolIdentity • Block the IP at the firewall/WAF");

            Add("RCE", Sev.Critical, Target.Url,
                @"(;|\||&&|\$\(|`)\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|ping|nslookup|ifconfig|ipconfig|powershell|pwsh|cmd|certutil|bitsadmin|net\s+user|echo|sleep|rm|chmod|python|perl|php)\b|\bcmd(\.exe)?\s*/c\b|\bpowershell(\.exe)?\s+-|/bin/(ba|z|da)?sh\b|\b(system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|assert|eval|create_function)\s*\(|\bbase64_decode\s*\(|\bwget\s+(-\S+\s+)*https?://|\bcurl\s+(-\S+\s+)*https?://|Runtime\.getRuntime|java\.lang\.(Runtime|ProcessBuilder)|\bnew-object\s+net\.webclient|\biex\s*\(|\binvoke-expression\b|\$IFS",
                "Command / Code Injection (สั่งรันคำสั่ง)", "Command / Code Injection",
                "พยายามแทรกคำสั่งระบบปฏิบัติการ (เช่น ;whoami, |wget, cmd.exe, powershell) หรือฟังก์ชันรันโค้ด (eval, system, exec) ลงในพารามิเตอร์ เพื่อให้ server รันคำสั่งนั้น",
                "Attempts to inject OS commands (e.g. ;whoami, |wget, cmd.exe, powershell) or code-execution functions (eval, system, exec) into parameters so the server runs them.",
                RceImpTH, RceImpEN,
                "ห้ามส่งค่าจากผู้ใช้เข้า shell/eval โดยตรง • validate/whitelist input • รัน web app ด้วยสิทธิ์ต่ำ • ใช้ WAF • ถ้าพบสถานะ 2xx ให้ตรวจหาไฟล์แปลกปลอมบน server",
                "Never pass user input to a shell/eval • Validate/whitelist input • Run the app with least privilege • Use a WAF • If any 2xx responses, hunt for dropped files on the server");

            Add("LOG4SHELL", Sev.Critical, Target.UrlAndHeaders,
                @"\$\{\s*(jndi|lower|upper|env|sys|::-|date|\$\{)",
                "Log4Shell (CVE-2021-44228)", "Log4Shell (CVE-2021-44228)",
                "แทรกข้อความ ${jndi:ldap://...} ใน URL หรือ header เพื่อให้ไลบรารี Java Log4j โหลดและรันโค้ดจากเครื่องของผู้โจมตี",
                "Injects ${jndi:ldap://...} into the URL or headers so the Java Log4j library fetches and runs attacker code.",
                "RCE บน server ที่ใช้ Java/Log4j เวอร์ชันที่มีช่องโหว่", "RCE on servers running a vulnerable Java/Log4j.",
                "อัปเดต Log4j เป็น 2.17.1 ขึ้นไป • ตรวจว่ามีระบบ Java อยู่หลัง server นี้หรือไม่ (เช่น reverse proxy)",
                "Upgrade Log4j to 2.17.1+ • Check whether any Java backend sits behind this server (e.g. reverse proxy)");

            Add("SHELLSHOCK", Sev.Critical, Target.UrlAndHeaders,
                @"\(\)\s*\{\s*:?\s*;?\s*\}\s*;",
                "Shellshock (CVE-2014-6271)", "Shellshock (CVE-2014-6271)",
                "ส่ง () { :; }; ใน header หรือ URL เพื่อรันคำสั่งผ่าน Bash บน CGI script",
                "Sends () { :; }; in headers or the URL to execute commands via Bash in CGI scripts.",
                "RCE บน server ที่มี CGI และ Bash รุ่นเก่า", "RCE on servers with CGI and an old Bash.",
                "อัปเดต Bash • ปิด CGI ที่ไม่ใช้", "Update Bash • Disable unused CGI");

            Add("WEBSHELL", Sev.Critical, Target.Url,
                @"/(cmd|cmdasp|shell|shell1|shell2|c99|c100|r57|wso|wso2|b374k|alfa|alfa-rex|webshell|backdoor|indoxploit|minishell|bypass|priv8|0x|1337|fox|sym|marijuana)\.(php\d?|phtml|asp|aspx|ashx|jsp|jspx|cfm)\b|/(uploads?|images?|img|tmp|temp|files|media|attachments?)/[^?]*\.(php\d?|phtml|aspx?|ashx|asmx|jsp|jspx|cer|asa)\b|\.(php|asp|aspx|jsp)\.(jpg|png|gif|txt)\b|;\.(jpg|png)\b|/\.well-known/[^?]*\.php|[?&](cmd|exec|command)=[^&]*(whoami|dir|ls|id|net\s|ipconfig)",
                "เรียกใช้ Web Shell / Backdoor", "Web Shell / Backdoor Access",
                "เรียกไฟล์ที่มีชื่อเหมือน web shell (cmd.aspx, shell.php, c99, r57, wso, b374k) หรือไฟล์สคริปต์ในโฟลเดอร์ upload/temp",
                "Requests files named like web shells (cmd.aspx, shell.php, c99, r57, wso, b374k) or script files inside upload/temp folders.",
                "ถ้าได้ 2xx อาจแปลว่ามี backdoor อยู่บน server แล้ว (ถูกเจาะแล้ว) ผู้โจมตีสั่งงานเครื่องได้เต็มที่",
                "A 2xx response may mean a backdoor already exists on the server (already compromised), giving the attacker full control.",
                "ถ้าได้ 200: ตัดเครื่องออกจากเครือข่าย เก็บหลักฐาน และตรวจไฟล์นั้นทันที • ห้ามรันสคริปต์ในโฟลเดอร์ upload • ตรวจ file integrity",
                "If 200: isolate the server, preserve evidence and inspect the file immediately • Disallow script execution in upload folders • Monitor file integrity");

            Add("SQLI", Sev.High, Target.Url,
                @"\bunion\b[\s\S]{0,40}\bselect\b|\bselect\b[\s\S]{1,120}\bfrom\b[\s\S]{0,120}(\bwhere\b|--|#|\binformation_schema\b|\bdual\b|\bsysobjects\b)|'\s*(or|and)\s*'?\s*\d+\s*'?\s*(=|<|>|like)|'\s*(or|and)\s*'[^']*'\s*=\s*'|\b(or|and)\s+\d+\s*=\s*\d+|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\bpg_sleep\s*\(|information_schema|\bxp_cmdshell\b|;\s*(drop|insert|update|delete|truncate|alter|exec|declare)\s|@@version|\b(extractvalue|updatexml)\s*\(|\bchar\s*\(\s*\d+\s*(,\s*\d+\s*)+\)|\bcast\s*\(.+\bas\s+(n?varchar|int)|\bload_file\s*\(|into\s+(out|dump)file|'\s*;\s*--|\border\s+by\s+\d+\s*(--|#)|0x[0-9a-f]{16,}",
                "SQL Injection", "SQL Injection",
                "แทรกคำสั่ง SQL (เช่น ' OR 1=1, UNION SELECT, SLEEP(), WAITFOR DELAY) ลงในพารามิเตอร์ เพื่ออ่านหรือแก้ไขข้อมูลในฐานข้อมูล หรือข้ามการ login",
                "Injects SQL (e.g. ' OR 1=1, UNION SELECT, SLEEP(), WAITFOR DELAY) into parameters to read/modify database data or bypass login.",
                "ข้อมูลในฐานข้อมูลรั่วทั้งหมด (เช่น ข้อมูลผู้ป่วย รหัสผ่าน) แก้ไขหรือลบข้อมูล ข้ามการยืนยันตัวตน และบางกรณีรันคำสั่งบน DB server ได้ (xp_cmdshell)",
                "Full database disclosure (e.g. patient records, passwords), data tampering/deletion, authentication bypass, and sometimes OS command execution on the DB server (xp_cmdshell).",
                "ใช้ Prepared Statement/Parameterized Query ทุกจุด • ใช้บัญชี DB สิทธิ์ต่ำ • ไม่แสดง error ของ SQL ให้ผู้ใช้เห็น • ถ้าพบ 5xx หรือ 2xx ที่ time-taken สูงผิดปกติ ให้ตรวจ endpoint นั้นทันที",
                "Use prepared statements/parameterized queries everywhere • Least-privilege DB accounts • Hide detailed SQL errors • Investigate endpoints returning 5xx, or 2xx with unusually long time-taken");

            Add("TRAVERSAL", Sev.High, Target.Url,
                @"\.\.[/\\]|[/\\]\.\.(?=[/\\]|$)|\.{3,}[/\\]|/etc/(passwd|shadow|hosts|issue|group)\b|\bwin\.ini\b|\bboot\.ini\b|[/\\]windows[/\\](system32|win\.ini|winsxs|system\.ini)|\\windows\\|/proc/self/|WEB-INF/web\.xml|c:[/\\](windows|inetpub|boot)",
                "Path Traversal / อ่านไฟล์ระบบ (LFI)", "Path Traversal / Local File Inclusion",
                "ใช้ ../ หรือ ..\\ เพื่อออกนอกโฟลเดอร์เว็บ และอ่านไฟล์ระบบ เช่น /etc/passwd, win.ini, web.config",
                "Uses ../ or ..\\ to escape the web root and read system files such as /etc/passwd, win.ini, web.config.",
                "อ่านไฟล์ config รหัสผ่าน และ source code ได้ บางกรณีนำไปสู่ RCE",
                "Disclosure of config files, credentials and source code; may lead to RCE.",
                "อย่านำ input ไปต่อเป็น path ของไฟล์ • ใช้ whitelist ชื่อไฟล์ • IIS Request Filtering: ปฏิเสธ '..' และตั้ง allowDoubleEscaping=false",
                "Never build file paths from input • Whitelist file names • IIS Request Filtering: deny '..' and set allowDoubleEscaping=false");

            Add("KNOWN_CVE", Sev.High, Target.Url,
                @"/autodiscover/autodiscover\.json.*@|/mapi/nspi|/owa/auth/(x|errorFE)\.js|/ecp/(y|DDI)/|Telerik\.Web\.UI\.WebResource\.axd\?type=rau|Telerik\.Web\.UI\.DialogHandler|class\.module\.classLoader|\binvokefunction\b|call_user_func_array|%\{[^}]*(#|@java|ognl)|\$\{[^}]*@java|\bognl\b|/vendor/phpunit/.*eval-stdin\.php|/_ignition/execute-solution|/wls-wsat/|/_async/AsyncResponseService|/mgmt/tm/util/bash|/tmui/login\.jsp/\.\.;|/remote/fgt_lang|/api/v2/cmdb/system/admin|/vpns/|/\+CSCOE\+/|/api/jsonws/invoke|/cgi-bin/luci/;stok|/boaform/|/GponForm/|/HNAP1|/setup\.cgi\?next_file|/shell\?cd\+|/solr/admin/(cores|info)|/actuator/gateway/routes|/druid/index\.html|/v2/_catalog|/aspnet_client/[^?]*\.aspx",
                "Exploit ช่องโหว่ที่รู้จัก (CVE)", "Known CVE Exploit Attempt",
                "รูปแบบ URL ตรงกับการโจมตีช่องโหว่ที่รู้จักกันดี เช่น Exchange ProxyShell/ProxyLogon, Telerik UI, Apache Struts (OGNL), Spring4Shell, ThinkPHP, PHPUnit, Laravel Ignition, WebLogic, F5 BIG-IP, Fortinet, Cisco, อุปกรณ์ router/IoT",
                "URL matches well-known exploits such as Exchange ProxyShell/ProxyLogon, Telerik UI, Apache Struts (OGNL), Spring4Shell, ThinkPHP, PHPUnit, Laravel Ignition, WebLogic, F5 BIG-IP, Fortinet, Cisco, router/IoT devices.",
                "ส่วนใหญ่เป็น RCE หรือข้ามการยืนยันตัวตน ถ้ามีซอฟต์แวร์นั้นจริงและยังไม่ได้ patch",
                "Mostly RCE or authentication bypass, if the product is deployed and unpatched.",
                "ตรวจว่ามีซอฟต์แวร์นั้นอยู่จริงหรือไม่ • ติดตั้ง patch ล่าสุด • ถ้าไม่มี ถือเป็นการสแกนแบบหว่านแห (block IP ได้)",
                "Check whether the product is actually deployed • Patch it • If not deployed it is opportunistic scanning (block the IP)");

            Add("RFI_SSRF", Sev.High, Target.Url,
                @"\b(php|file|gopher|dict|phar|expect|jar|netdoc|ldap|ldaps|tftp|zip|glob|data)://|\bdata:(text|application)/[a-z+-]+;base64|169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|=(https?|ftp)://[^&]*\.(txt|php|sh|pl|py)\?*(&|$)",
                "Remote File Inclusion / SSRF", "Remote File Inclusion / SSRF",
                "ส่ง URL หรือ wrapper (php://, file://, gopher://, 169.254.169.254) ในพารามิเตอร์ เพื่อให้ server โหลดไฟล์จากภายนอก หรือเรียกบริการภายในแทนผู้โจมตี",
                "Passes URLs or wrappers (php://, file://, gopher://, 169.254.169.254) in parameters so the server includes remote files or calls internal services on the attacker's behalf.",
                "รันโค้ดจากภายนอก อ่านไฟล์ในเครื่อง และเข้าถึงระบบภายในหรือ cloud metadata (ขโมย credential)",
                "Remote code inclusion, local file read, access to internal systems or cloud metadata (credential theft).",
                "ปิด allow_url_include • whitelist ปลายทางที่ server เรียกออกได้ • บล็อกไม่ให้ app เรียก IP ภายในหรือ metadata",
                "Disable allow_url_include • Whitelist outbound destinations • Block the app from reaching internal IPs/metadata");

            Add("XSS", Sev.High, Target.Url,
                @"<\s*/?\s*script|javascript\s*:|vbscript\s*:|\bon(error|load|mouseover|focus|blur|click|mouseenter|toggle|animationstart|pointerover)\s*=|<\s*(img|svg|iframe|body|details|video|audio|object|embed|marquee|input)\b[^>]*(on\w+|src|data)\s*=|\balert\s*\(|\bprompt\s*\(|document\.(cookie|domain|location)|String\.fromCharCode|<\s*svg|\bexpression\s*\(",
                "Cross-Site Scripting (XSS)", "Cross-Site Scripting (XSS)",
                "แทรกโค้ด JavaScript/HTML (เช่น <script>, onerror=, javascript:) เพื่อให้ไปรันในเบราว์เซอร์ของผู้ใช้คนอื่น",
                "Injects JavaScript/HTML (e.g. <script>, onerror=, javascript:) to run in other users' browsers.",
                "ขโมย session/cookie ของผู้ใช้ (เช่น แพทย์หรือ admin) ทำรายการในนามผู้ใช้ หลอกให้กรอกรหัสผ่าน",
                "Session/cookie theft (e.g. doctors or admins), actions on behalf of users, credential phishing.",
                "Encode output ทุกจุด (HTML/JS/URL) • ตั้ง Content-Security-Policy • ตั้ง cookie เป็น HttpOnly และ Secure",
                "Encode all output (HTML/JS/URL) • Set a Content-Security-Policy • Use HttpOnly and Secure cookies");

            Add("SCANNER", Sev.Medium, Target.UserAgent,
                @"sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|netsparker|invicti|wpscan|dirbuster|\bdirb\b|gobuster|ffuf|feroxbuster|wfuzz|hydra|openvas|nessus|qualys|w3af|owasp|\bzap\b|jaeles|nemesiis|commix|xsstrike|arachni|skipfish|whatweb|interactsh|fuzz|havij|pangolin|appscan|webinspect|burp|metasploit|\bmsf\b|paros|joomscan|droopescan|cmsmap|\bxray\b|afrog|tsunami",
                "เครื่องมือสแกนช่องโหว่", "Vulnerability Scanner Tool",
                "User-Agent ระบุชื่อเครื่องมือโจมตีหรือสแกนช่องโหว่ เช่น sqlmap, nikto, nuclei, acunetix, wpscan, gobuster, nemesiis",
                "The User-Agent names an attack/vulnerability scanning tool such as sqlmap, nikto, nuclei, acunetix, wpscan, gobuster, nemesiis.",
                "บ่งบอกว่ามีคนกำลังสแกนหาช่องโหว่อย่างจริงจัง และมักตามด้วยการโจมตีจริง",
                "Someone is actively scanning for vulnerabilities; real attacks often follow.",
                "Block IP • ตรวจ request อื่นจาก IP เดียวกันว่ามีอันไหนได้ 2xx • ถ้าเป็นการทดสอบเจาะระบบที่ได้รับอนุญาต ให้ยืนยันกับทีม",
                "Block the IP • Check other requests from the same IP for 2xx responses • If it is an authorised pentest, confirm with the team").OutcomeRelevant = false;

            Add("SENSITIVE_FILE", Sev.Medium, Target.Url,
                @"/\.(env|git|svn|hg|bzr|DS_Store|htaccess|htpasswd|aws|ssh|docker|dockerenv|npmrc|bash_history|vscode|idea)(/|\b)|/web\.config\b|/wp-config\.php|/appsettings(\.\w+)?\.json|/(config|configuration|settings|database|db|connection)\.(php|inc|bak|old|json|ya?ml|ini|xml|txt)\b|/(phpinfo|info|pi|test)\.php\b|/server-(status|info)\b|/trace\.axd|/elmah\.axd|/actuator(/|$)|/id_[rd]sa\b|/composer\.(json|lock)|/package\.json|/\.?credentials\b|\.(bak|old|orig|save|swp|sql|mdb|sqlite3?|tar|tgz|gz|zip|rar|7z|backup|dump|bkp|pem|key|pfx|p12|kdbx)(\?|$)|/(backup|backups|dump|db_backup)(/|$)",
                "ค้นหาไฟล์ลับ / config / backup", "Sensitive File / Config / Backup Probing",
                "พยายามดาวน์โหลดไฟล์ที่ไม่ควรเปิดเผย เช่น .env, .git/, web.config, wp-config, appsettings.json, ไฟล์ .bak/.sql/.zip, phpinfo.php",
                "Tries to download files that should never be public, e.g. .env, .git/, web.config, wp-config, appsettings.json, .bak/.sql/.zip files, phpinfo.php.",
                "ถ้าได้ 200: รหัสผ่านฐานข้อมูล API key และ source code รั่ว ผู้โจมตีนำไปเจาะต่อได้ทันที",
                "If 200: database passwords, API keys and source code leak and can be used for further attacks immediately.",
                "ถ้าได้ 200 ให้ลบไฟล์นั้นออกจาก web root และเปลี่ยนรหัสผ่าน/key ทั้งหมดที่อยู่ในไฟล์ • ห้ามเก็บ backup ใน web root • บล็อกไฟล์ที่ขึ้นต้นด้วยจุด (.*)",
                "If 200, remove the file from the web root and rotate every password/key in it • Never keep backups in the web root • Block dot-files (.*)");

            Add("XXE", Sev.Medium, Target.Url,
                @"<!ENTITY|<!DOCTYPE[^>]*\[|SYSTEM\s+[""']?(file|https?|php)://",
                "XML External Entity (XXE)", "XML External Entity (XXE)",
                "ส่ง XML ที่มี <!ENTITY ... SYSTEM> เพื่อให้ XML parser อ่านไฟล์ในเครื่องหรือเรียก URL ภายใน",
                "Sends XML containing <!ENTITY ... SYSTEM> so the XML parser reads local files or calls internal URLs.",
                "อ่านไฟล์ในเครื่อง ทำ SSRF หรือทำให้ระบบล่ม (DoS)", "Local file read, SSRF, or denial of service.",
                "ปิด DTD และ external entity ใน XML parser", "Disable DTDs and external entities in the XML parser");

            Add("CRLF", Sev.Medium, Target.RawUrl,
                @"%0d%0a|%0d(?=(set-cookie|location|content-))|%0a(set-cookie|location|content-type|content-length)|%e5%98%8a%e5%98%8d",
                "CRLF / HTTP Header Injection", "CRLF / HTTP Header Injection",
                "แทรกอักขระขึ้นบรรทัดใหม่ (%0d%0a) เพื่อเพิ่ม header ปลอม เช่น Set-Cookie หรือ Location",
                "Injects line breaks (%0d%0a) to add forged headers such as Set-Cookie or Location.",
                "Session fixation, cache poisoning, redirect ไปเว็บปลอม หรือ XSS", "Session fixation, cache poisoning, redirects to fake sites, or XSS.",
                "กรอง \\r และ \\n ออกจากค่าที่นำไปใส่ใน header • ใช้ framework ที่ encode header ให้อัตโนมัติ",
                "Strip \\r and \\n from values placed in headers • Use a framework that encodes headers automatically");

            Add("ENCODING", Sev.Medium, Target.RawUrl,
                @"%00|%2500|%252e|%252f|%255c|%2527|%253c|%c0%ae|%c0%af|%c1%9c|%c1%1c|%e0%80%af|%u002e|%u2215|%u2216|%uff0e",
                "หลบการตรวจด้วย Encoding พิเศษ", "Encoding Evasion (null byte / double encoding)",
                "ใช้ %00 (null byte), double encoding (%252e) หรือ overlong UTF-8 (%c0%af) เพื่อหลบ WAF หรือการตรวจ path",
                "Uses %00 (null byte), double encoding (%252e) or overlong UTF-8 (%c0%af) to evade the WAF or path checks.",
                "ทำให้ตัวกรองถูกข้าม และนำไปสู่ path traversal หรือ injection อื่น", "Bypasses filters, leading to path traversal or other injections.",
                "IIS Request Filtering: ตั้ง allowDoubleEscaping=false • ปฏิเสธ request ที่มี %00",
                "IIS Request Filtering: allowDoubleEscaping=false • Reject requests containing %00");

            Pii = Add("PII_URL", Sev.Medium, Target.Url,
                @"\bHN\s*[:=]\s*\d{4,}|[?&](hn|password|passwd|pwd|pass|passcode|pin|otp|token|access_token|id_token|refresh_token|apikey|api_key|secret|client_secret|citizen_?id|idcard|id_card|national_?id|ssn|creditcard|cardno)=[^&]+",
                "ข้อมูลอ่อนไหวใน URL (PII/รหัสผ่าน)", "Sensitive Data in URL (PII/Credentials)",
                "(ไม่ใช่การโจมตี แต่เป็นความเสี่ยง) พบข้อมูลส่วนบุคคลหรือความลับใน URL/query string เช่น HN ผู้ป่วย, password=, token= ข้อมูลเหล่านี้จะถูกบันทึกใน log, proxy และ history ของเบราว์เซอร์ และถ้าส่งผ่าน HTTP (port 80) จะถูกดักฟังได้",
                "(Not an attack, but a risk) Personal or secret data was found in the URL/query string, e.g. patient HN, password=, token=. These end up in logs, proxies and browser history, and can be sniffed over plain HTTP (port 80).",
                "ข้อมูลรั่วผ่าน log หรือเครือข่าย เสี่ยงผิด PDPA (ข้อมูลสุขภาพเป็นข้อมูลอ่อนไหวตามมาตรา 26)",
                "Data leakage through logs or the network; PDPA/GDPR/HIPAA compliance risk (health data is sensitive data).",
                "ส่งข้อมูลผ่าน POST body บน HTTPS เท่านั้น • ไม่ใส่รหัสผ่าน/token ใน URL • จำกัดสิทธิ์การเข้าถึงไฟล์ log และกำหนดอายุการเก็บ",
                "Send data only in a POST body over HTTPS • Never put passwords/tokens in URLs • Restrict access to log files and set a retention period");
            Pii.OutcomeRelevant = false;

            Add("ADMIN_PROBE", Sev.Low, Target.Url,
                @"/wp-(login|admin|content|includes|json)|/xmlrpc\.php|/(phpmyadmin|pma|myadmin|mysqladmin|dbadmin|adminer)(\.php)?(/|$)|/manager/html|/host-manager|/cgi-bin/|/administrator(/|$)|/admin(istration)?(\.php|\.aspx?|/|$)|/(user|admin)/login|/jenkins|/solr(/|$)|/jmx-console|/web-console|/axis2|/rdweb|/remote/login|/global-protect|/dana-na|/webmail|/roundcube",
                "สแกนหน้า Admin / CMS", "Admin Panel / CMS Probing",
                "ไล่หาหน้า admin หรือระบบสำเร็จรูป เช่น wp-login.php, xmlrpc.php, phpMyAdmin, /manager/html, cgi-bin, หน้า login ของ VPN",
                "Looks for admin pages or off-the-shelf systems such as wp-login.php, xmlrpc.php, phpMyAdmin, /manager/html, cgi-bin, VPN login pages.",
                "เป็นขั้นแรกก่อน brute force หรือ exploit ถ้าหน้าเหล่านั้นมีอยู่จริง", "A first step before brute force or exploitation if those pages exist.",
                "จำกัดหน้า admin ให้เข้าได้เฉพาะ IP ภายในหรือ VPN • ใช้ MFA • ลบระบบที่ไม่ใช้",
                "Restrict admin pages to internal IPs/VPN • Use MFA • Remove unused systems");

            Add("METHOD", Sev.Low, Target.Method,
                @"^(PUT|DELETE|TRACE|TRACK|CONNECT|PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK|DEBUG|SEARCH)$",
                "HTTP Method ผิดปกติ", "Unusual HTTP Method",
                "ใช้ method ที่ไม่ค่อยใช้ เช่น PUT, DELETE, TRACE, PROPFIND (WebDAV) อาจเป็นการลองอัปโหลดไฟล์หรือหาช่องโหว่ (บาง API ใช้ PUT/DELETE ตามปกติ)",
                "Uses rarely used methods such as PUT, DELETE, TRACE, PROPFIND (WebDAV), possibly to upload files or find weaknesses (some APIs use PUT/DELETE legitimately).",
                "ถ้า PUT/MOVE ได้ 2xx อาจอัปโหลด webshell ได้ ส่วน TRACE เปิดทางให้ Cross-Site Tracing",
                "If PUT/MOVE return 2xx a web shell may be uploadable; TRACE enables Cross-Site Tracing.",
                "ปิด WebDAV ถ้าไม่ใช้ • อนุญาตเฉพาะ method ที่จำเป็นใน Request Filtering",
                "Disable WebDAV if unused • Allow only the required methods in Request Filtering");

            Add("OPEN_REDIRECT", Sev.Low, Target.Url,
                @"[?&](redirect|redirect_url|redirecturl|return|returnurl|return_url|returnto|next|url|goto|continue|dest|destination|target|rurl|forward)=\s*(https?:)?(//|\\\\)[^/\\&]",
                "Open Redirect", "Open Redirect",
                "พารามิเตอร์ redirect ชี้ไปยังโดเมนภายนอก อาจถูกใช้หลอกผู้ใช้ไปเว็บ phishing โดยอาศัยโดเมนของเรา",
                "A redirect parameter points to an external domain and can be abused to send users to phishing sites using our domain.",
                "Phishing ที่ดูน่าเชื่อถือ และขโมย token OAuth", "Convincing phishing and OAuth token theft.",
                "Whitelist ปลายทาง redirect • อนุญาตเฉพาะ path ภายใน", "Whitelist redirect targets • Allow internal paths only");

            Add("SCRIPT_CLIENT", Sev.Info, Target.UserAgent,
                @"python-requests|python-urllib|python-httpx|aiohttp|go-http-client|libwww-perl|lwp::|^curl/|^wget/|^java/|okhttp|axios/|node-fetch|apache-httpclient|scrapy|censys|shodan|expanse|internet-measurement|leakix|l9explore|netcraft|onyphe|binaryedge|criminalip|zoomeye|ahrefs|semrush|mj12bot|dotbot|petalbot|bytespider|gptbot|ccbot",
                "สคริปต์อัตโนมัติ / Internet scanner", "Automated Script / Internet Scanner",
                "User-Agent เป็นไลบรารีหรือบริการสแกนอินเทอร์เน็ต (python-requests, curl, Go-http-client, Censys, Shodan) อาจเป็นระบบปกติหรือ bot ก็ได้",
                "The User-Agent is a library or an internet-wide scanning service (python-requests, curl, Go-http-client, Censys, Shodan); may be legitimate or a bot.",
                "โดยตัวเองไม่อันตราย ใช้ประกอบการพิจารณากับรายการอื่นจาก IP เดียวกัน",
                "Not harmful by itself; use it as context with other findings from the same IP.",
                "ตรวจว่าเป็นระบบภายในที่รู้จักหรือไม่ • ถ้าไม่รู้จักและยิงถี่ ให้ rate-limit",
                "Check whether it is a known internal system • Rate-limit if unknown and frequent").OutcomeRelevant = false;

            BruteForce = Add("BRUTE_FORCE", Sev.High, Target.Behavior, null,
                "Brute Force / เดารหัสผ่าน", "Brute Force / Password Guessing",
                "IP เดียวส่ง request ไปหน้า login หรือได้ 401 จำนวนมากในเวลาสั้น (ตั้งแต่ 20 ครั้งใน 10 นาที)",
                "A single IP sent many requests to login endpoints or received many 401s in a short time (20+ within 10 minutes).",
                "ถ้าเดาถูกจะเข้าระบบในนามผู้ใช้จริง (เช่น แพทย์) และเข้าถึงข้อมูลผู้ป่วยได้",
                "If a password is guessed, the attacker logs in as a real user (e.g. a doctor) and reaches patient data.",
                "ล็อกบัญชีหรือหน่วงเวลาเมื่อใส่ผิดหลายครั้ง • ใช้ MFA • rate-limit ต่อ IP • ตรวจว่ามี login สำเร็จหลังถูกเดาหรือไม่",
                "Lock out or delay after repeated failures • Use MFA • Rate-limit per IP • Check for a successful login after the guessing");
            BruteForce.OutcomeRelevant = false;

            Enumeration = Add("ENUMERATION", Sev.Medium, Target.Behavior, null,
                "ไล่สแกนไฟล์/โฟลเดอร์ (404 จำนวนมาก)", "Directory/File Enumeration (many 404s)",
                "IP เดียวได้ 404 จำนวนมากกับ path ต่างๆ (ตั้งแต่ 40 ครั้ง และ 20 path ขึ้นไป) แปลว่ากำลังไล่เดาหาไฟล์หรือหน้าที่ซ่อนอยู่",
                "A single IP received many 404s across different paths (40+ hits and 20+ paths), i.e. guessing for hidden files or pages.",
                "พบไฟล์หรือหน้าที่ไม่ควรเปิดเผย แล้วนำไปโจมตีต่อ", "Finds files or pages that should be hidden and uses them for further attacks.",
                "Block หรือ rate-limit IP • ตรวจ request ของ IP นี้ที่ได้ 200", "Block or rate-limit the IP • Review this IP's requests that got 200");
            Enumeration.OutcomeRelevant = false;

            Flood = Add("FLOOD", Sev.Medium, Target.Behavior, null,
                "ยิงถี่ผิดปกติ / DoS", "High Request Rate / DoS",
                "IP เดียวส่ง request ตั้งแต่ 300 ครั้งต่อนาที อาจเป็นการโจมตีให้ระบบล่ม (DoS), bot ดูดข้อมูล หรือแอปที่ retry ผิดพลาด",
                "A single IP sent 300+ requests per minute: possible denial of service, data-scraping bot, or a misbehaving app retry loop.",
                "ระบบช้าหรือล่ม ผู้ใช้จริงใช้งานไม่ได้", "Slow or unavailable service for real users.",
                "ตั้ง Dynamic IP Restrictions ใน IIS • rate-limit ที่ WAF/load balancer • ถ้าเป็น IP ภายในให้ตรวจแอปที่ยิงมา",
                "Enable IIS Dynamic IP Restrictions • Rate-limit at the WAF/load balancer • If internal, check the calling application");
            Flood.OutcomeRelevant = false;
        }
    }

    // ------------------------------------------------------------------ data
    public class LogEntry
    {
        public DateTime? Time;
        public string Ip = "", Method = "", Stem = "", Query = "", Ua = "", Referer = "", Raw = "";
        public int Status, Port;
        public long TimeTaken = -1;
    }

    public class Finding
    {
        public Rule Rule;
        public DateTime? Time;
        public string Ip = "", Method = "", Url = "", Ua = "", Raw = "", File = "", DetailTH = "", DetailEN = "";
        public int Status, Port;
        public long Line, TimeTaken = -1;
        public Outcome Outcome;
        public bool Behavior;
        public string Detail { get { return L.T(DetailTH, DetailEN); } }
    }

    public class RuleStat
    {
        public long Count, Success;
        public HashSet<string> Ips = new HashSet<string>();
    }

    public class IpStat
    {
        public string Ip;
        public bool Internal;
        public long Total, AttackLines, N404, Success;
        public int MaxSev = -1;
        public DateTime? First, Last;
        public HashSet<string> Paths404 = new HashSet<string>();
        public Dictionary<long, int> PerMinute = new Dictionary<long, int>();
        public List<DateTime> LoginTimes = new List<DateTime>();
        public HashSet<Rule> Rules = new HashSet<Rule>();

        public string RuleNames()
        {
            return string.Join(", ", Rules.OrderByDescending(r => r.Severity).Select(r => r.Name).ToArray());
        }
    }

    public class FileStat
    {
        public string Path, Error = "";
        public long Lines, Parsed, Findings, Success;
        public DateTime? First, Last;
    }

    public class ScanResult
    {
        public List<FileStat> FileStats = new List<FileStat>();
        public List<Finding> Findings = new List<Finding>();
        public Dictionary<string, IpStat> Ips = new Dictionary<string, IpStat>();
        public Dictionary<Rule, RuleStat> Stats = new Dictionary<Rule, RuleStat>();
        public List<string> Files = new List<string>();
        public long Lines, Parsed, TotalFindings;
        public DateTime? First, Last;
        public bool Truncated, Cancelled;
        public TimeSpan Elapsed;

        public RuleStat Stat(Rule r)
        {
            RuleStat s;
            if (!Stats.TryGetValue(r, out s)) { s = new RuleStat(); Stats[r] = s; }
            return s;
        }
    }

    // ------------------------------------------------------------------ parsing
    public class LogParser
    {
        static readonly string[] DefaultIis = { "date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "s-port", "cs-username",
            "c-ip", "cs(User-Agent)", "cs(Referer)", "sc-status", "sc-substatus", "sc-win32-status", "time-taken" };
        static readonly Regex Combined = new Regex(@"^(\S+) \S+ (\S+) \[([^\]]+)\] ""((?:[^""\\]|\\.)*)"" (\d{3}) (\S+)(?: ""((?:[^""\\]|\\.)*)"" ""((?:[^""\\]|\\.)*)"")?", RegexOptions.Compiled);
        static readonly Regex IisStart = new Regex(@"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} ", RegexOptions.Compiled);

        string[] fields;
        Dictionary<string, int> idx;

        void SetFields(string[] f)
        {
            fields = f;
            idx = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < f.Length; i++) if (!idx.ContainsKey(f[i])) idx[f[i]] = i;
        }

        public LogEntry Parse(string line)
        {
            if (line.Length == 0) return null;
            if (line[0] == '#')
            {
                if (line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase))
                    SetFields(line.Substring(8).Trim().Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries));
                return null;
            }
            if (fields != null) return ParseIis(line);
            if (IisStart.IsMatch(line)) { SetFields(DefaultIis); return ParseIis(line); }
            return ParseCombined(line);
        }

        LogEntry ParseIis(string line)
        {
            string[] tok = line.Split(' ');
            int n = fields.Length;
            string[] v = new string[n];
            int si;
            if (tok.Length > n && idx.TryGetValue("cs-uri-stem", out si))
            {
                // the stem may contain raw spaces (seen in attack payloads): keep fields on both sides aligned
                int after = n - si - 1;
                for (int i = 0; i < si; i++) v[i] = tok[i];
                for (int j = 0; j < after; j++) v[si + 1 + j] = tok[tok.Length - after + j];
                v[si] = string.Join(" ", tok, si, tok.Length - after - si);
            }
            else
            {
                for (int i = 0; i < n && i < tok.Length; i++) v[i] = tok[i];
            }

            var e = new LogEntry();
            e.Raw = line;
            e.Ip = G(v, "c-ip");
            e.Method = G(v, "cs-method");
            e.Stem = G(v, "cs-uri-stem");
            e.Query = G(v, "cs-uri-query");
            e.Ua = G(v, "cs(user-agent)").Replace('+', ' ');
            e.Referer = G(v, "cs(referer)");
            int.TryParse(G(v, "sc-status"), out e.Status);
            int.TryParse(G(v, "s-port"), out e.Port);
            long tt;
            if (long.TryParse(G(v, "time-taken"), out tt)) e.TimeTaken = tt;
            DateTime dt;
            if (DateTime.TryParseExact(G(v, "date") + " " + G(v, "time"), "yyyy-MM-dd HH:mm:ss",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out dt)) e.Time = dt;
            if (e.Method.Length == 0 && e.Stem.Length == 0) return null;
            return e;
        }

        string G(string[] v, string name)
        {
            int k;
            if (!idx.TryGetValue(name, out k) || k >= v.Length) return "";
            string s = v[k];
            return (s == null || s == "-") ? "" : s;
        }

        static LogEntry ParseCombined(string line)
        {
            var m = Combined.Match(line);
            if (!m.Success) return null;
            var e = new LogEntry();
            e.Raw = line;
            e.Ip = m.Groups[1].Value;
            string ts = m.Groups[3].Value;
            DateTime dt;
            if (ts.Length >= 20 && DateTime.TryParseExact(ts.Substring(0, 20), "dd/MMM/yyyy:HH:mm:ss",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out dt)) e.Time = dt;
            string req = m.Groups[4].Value;
            string[] parts = req.Split(' ');
            string url;
            if (parts.Length >= 2)
            {
                e.Method = parts[0];
                int end = parts.Length;
                if (parts[end - 1].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase)) end--;
                url = string.Join(" ", parts, 1, Math.Max(0, end - 1));
            }
            else url = req;
            int q = url.IndexOf('?');
            if (q >= 0) { e.Stem = url.Substring(0, q); e.Query = url.Substring(q + 1); }
            else e.Stem = url;
            int.TryParse(m.Groups[5].Value, out e.Status);
            e.Referer = m.Groups[7].Value == "-" ? "" : m.Groups[7].Value;
            e.Ua = m.Groups[8].Value == "-" ? "" : m.Groups[8].Value;
            return e;
        }
    }

    // ------------------------------------------------------------------ scanner
    public class Scanner
    {
        public const int MaxStored = 300000;
        public Action<int, string> OnProgress;
        public volatile bool Cancel;

        public static bool IsInternal(string ip)
        {
            IPAddress a;
            if (!IPAddress.TryParse(ip, out a)) return false;
            if (IPAddress.IsLoopback(a)) return true;
            byte[] b = a.GetAddressBytes();
            if (b.Length == 4)
                return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168)
                    || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
            return a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || b[0] == 0xfc || b[0] == 0xfd;
        }

        public static string Decode(string s)
        {
            string d = s ?? "";
            for (int i = 0; i < 2; i++)
            {
                string n;
                try { n = WebUtility.UrlDecode(d); } catch { break; }
                if (n == d) break;
                d = n;
            }
            return d;
        }

        public static List<string> Expand(IEnumerable<string> paths)
        {
            var list = new List<string>();
            foreach (var p in paths)
            {
                if (Directory.Exists(p))
                {
                    try
                    {
                        list.AddRange(Directory.GetFiles(p, "*.log", SearchOption.AllDirectories));
                        list.AddRange(Directory.GetFiles(p, "*.txt", SearchOption.AllDirectories));
                    }
                    catch { }
                }
                else if (File.Exists(p)) list.Add(p);
            }
            return list.Select(x => { try { return Path.GetFullPath(x); } catch { return x; } }).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        }

        static Outcome Judge(int s)
        {
            if (s >= 200 && s < 300) return Outcome.Success;
            if (s >= 300 && s < 400) return Outcome.Redirect;
            if (s == 401 || s == 403 || s == 406 || s == 418 || s == 429) return Outcome.Blocked;
            if (s >= 400 && s < 500) return Outcome.Failed;
            if (s >= 500) return Outcome.ServerError;
            return Outcome.NA;
        }

        void Report(int pct, string msg)
        {
            var h = OnProgress;
            if (h != null) h(pct, msg);
        }

        FileStat cur;

        public ScanResult Run(IList<string> files)
        {
            var r = new ScanResult();
            var sw = Stopwatch.StartNew();
            long total = 0, done = 0;
            foreach (var f in files) { try { total += new FileInfo(f).Length; } catch { } }
            if (total == 0) total = 1;
            int lastPct = -1;

            foreach (var file in files)
            {
                if (Cancel) break;
                r.Files.Add(file);
                var fst = new FileStat();
                fst.Path = file;
                r.FileStats.Add(fst);
                cur = fst;
                var parser = new LogParser();
                long len = 0;
                try
                {
                    using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (var sr = new StreamReader(fs, Encoding.UTF8, true, 1 << 16))
                    {
                        len = fs.Length;
                        string line;
                        long ln = 0;
                        while ((line = sr.ReadLine()) != null)
                        {
                            ln++;
                            r.Lines++;
                            fst.Lines++;
                            LogEntry e = null;
                            try { e = parser.Parse(line); } catch { }
                            if (e != null) Process(r, e, file, ln);
                            if ((ln & 4095) == 0)
                            {
                                if (Cancel) break;
                                int pct = (int)((done + fs.Position) * 100 / total);
                                if (pct != lastPct) { lastPct = pct; Report(pct, Path.GetFileName(file)); }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    fst.Error = ex.Message;
                    Report(lastPct < 0 ? 0 : lastPct, Path.GetFileName(file) + ": " + ex.Message);
                }
                done += len;
            }

            r.Cancelled = Cancel;
            Report(99, L.T("กำลังวิเคราะห์พฤติกรรม...", "Analysing behaviour..."));
            PostProcess(r);
            r.Findings.Sort(DefaultOrder);
            sw.Stop();
            r.Elapsed = sw.Elapsed;
            Report(100, "");
            return r;
        }

        public static int DefaultOrder(Finding a, Finding b)
        {
            int c = ((int)b.Rule.Severity).CompareTo((int)a.Rule.Severity);
            if (c != 0) return c;
            c = (b.Outcome == Outcome.Success).CompareTo(a.Outcome == Outcome.Success);
            if (c != 0) return c;
            return Nullable.Compare(a.Time, b.Time);
        }

        IpStat GetIp(ScanResult r, string ip)
        {
            IpStat st;
            if (!r.Ips.TryGetValue(ip, out st))
            {
                st = new IpStat();
                st.Ip = ip;
                st.Internal = IsInternal(ip);
                r.Ips[ip] = st;
            }
            return st;
        }

        void Process(ScanResult r, LogEntry e, string file, long ln)
        {
            r.Parsed++;
            cur.Parsed++;
            if (e.Time.HasValue)
            {
                if (!cur.First.HasValue || e.Time < cur.First) cur.First = e.Time;
                if (!cur.Last.HasValue || e.Time > cur.Last) cur.Last = e.Time;
            }
            if (e.Time.HasValue)
            {
                if (!r.First.HasValue || e.Time < r.First) r.First = e.Time;
                if (!r.Last.HasValue || e.Time > r.Last) r.Last = e.Time;
            }
            IpStat st = GetIp(r, e.Ip);
            st.Total++;
            if (e.Time.HasValue)
            {
                if (!st.First.HasValue || e.Time < st.First) st.First = e.Time;
                if (!st.Last.HasValue || e.Time > st.Last) st.Last = e.Time;
                long minute = e.Time.Value.Ticks / TimeSpan.TicksPerMinute;
                int c;
                st.PerMinute.TryGetValue(minute, out c);
                st.PerMinute[minute] = c + 1;
                if (e.Status == 401 || (string.Equals(e.Method, "POST", StringComparison.OrdinalIgnoreCase) && RuleBook.LoginRx.IsMatch(e.Stem)))
                    st.LoginTimes.Add(e.Time.Value);
            }
            if (e.Status == 404)
            {
                st.N404++;
                if (st.Paths404.Count < 500) st.Paths404.Add(e.Stem);
            }

            string rawUrl = e.Query.Length > 0 ? e.Stem + "?" + e.Query : e.Stem;
            string url = Decode(rawUrl);
            string hdr = e.Ua + " " + Decode(e.Referer);
            bool attackLine = false;

            foreach (var rule in RuleBook.All)
            {
                bool hit;
                switch (rule.Target)
                {
                    case Target.Url: hit = rule.Rx.IsMatch(url); break;
                    case Target.UrlAndHeaders: hit = rule.Rx.IsMatch(url) || rule.Rx.IsMatch(hdr); break;
                    case Target.UserAgent: hit = e.Ua.Length > 0 && rule.Rx.IsMatch(e.Ua); break;
                    case Target.Method: hit = rule.Rx.IsMatch(e.Method); break;
                    case Target.RawUrl: hit = rule.Rx.IsMatch(rawUrl); break;
                    default: continue;
                }
                if (!hit) continue;

                var f = new Finding();
                f.Rule = rule; f.Time = e.Time; f.Ip = e.Ip; f.Method = e.Method; f.Url = url; f.Ua = e.Ua;
                f.Raw = e.Raw.Length > 4000 ? e.Raw.Substring(0, 4000) + "..." : e.Raw;
                f.File = file; f.Line = ln; f.Status = e.Status; f.Port = e.Port; f.TimeTaken = e.TimeTaken;
                f.Outcome = rule.OutcomeRelevant ? Judge(e.Status) : Outcome.NA;
                if (rule == RuleBook.Pii && e.Port == 80)
                {
                    f.DetailTH = "ส่งผ่าน HTTP port 80 (ไม่เข้ารหัส) ดักฟังได้";
                    f.DetailEN = "Sent over plain HTTP port 80 (unencrypted), can be sniffed";
                }

                var rs = r.Stat(rule);
                rs.Count++;
                rs.Ips.Add(e.Ip);
                if (f.Outcome == Outcome.Success) rs.Success++;
                r.TotalFindings++;
                cur.Findings++;
                if (f.Outcome == Outcome.Success && rule.Severity >= Sev.Medium) cur.Success++;

                st.Rules.Add(rule);
                if ((int)rule.Severity > st.MaxSev) st.MaxSev = (int)rule.Severity;
                if (rule.Severity >= Sev.Low && rule != RuleBook.Pii) attackLine = true;
                if (f.Outcome == Outcome.Success && rule.Severity >= Sev.Medium) st.Success++;

                if (r.Findings.Count < MaxStored) r.Findings.Add(f); else r.Truncated = true;
            }
            if (attackLine) st.AttackLines++;
        }

        void AddBehavior(ScanResult r, Rule rule, IpStat st, DateTime? time, string th, string en)
        {
            var f = new Finding();
            f.Rule = rule; f.Ip = st.Ip; f.Time = time; f.Behavior = true; f.Outcome = Outcome.NA;
            f.DetailTH = th; f.DetailEN = en;
            var rs = r.Stat(rule);
            rs.Count++;
            rs.Ips.Add(st.Ip);
            r.TotalFindings++;
            st.Rules.Add(rule);
            if ((int)rule.Severity > st.MaxSev) st.MaxSev = (int)rule.Severity;
            r.Findings.Add(f);
        }

        void PostProcess(ScanResult r)
        {
            foreach (var st in r.Ips.Values)
            {
                if (st.LoginTimes.Count >= 20)
                {
                    st.LoginTimes.Sort();
                    int best = 0, bi = 0, j = 0;
                    var win = TimeSpan.FromMinutes(10);
                    for (int i = 0; i < st.LoginTimes.Count; i++)
                    {
                        while (st.LoginTimes[i] - st.LoginTimes[j] > win) j++;
                        if (i - j + 1 > best) { best = i - j + 1; bi = j; }
                    }
                    if (best >= 20)
                    {
                        string t = st.LoginTimes[bi].ToString("yyyy-MM-dd HH:mm");
                        AddBehavior(r, RuleBook.BruteForce, st, st.LoginTimes[bi],
                            string.Format("พยายาม login/ได้ 401 จำนวน {0} ครั้งภายใน 10 นาที (เริ่ม {1}) รวมทั้งหมด {2} ครั้ง", best, t, st.LoginTimes.Count),
                            string.Format("{0} login attempts/401s within 10 minutes (from {1}), {2} in total", best, t, st.LoginTimes.Count));
                    }
                }
                if (st.N404 >= 40 && st.Paths404.Count >= 20)
                {
                    AddBehavior(r, RuleBook.Enumeration, st, st.First,
                        string.Format("ได้ 404 จำนวน {0} ครั้ง กับ path ต่างกันอย่างน้อย {1} path", st.N404, st.Paths404.Count),
                        string.Format("{0} responses were 404 across at least {1} distinct paths", st.N404, st.Paths404.Count));
                }
                if (st.PerMinute.Count > 0)
                {
                    var max = st.PerMinute.OrderByDescending(kv => kv.Value).First();
                    if (max.Value >= 300)
                    {
                        var t = new DateTime(max.Key * TimeSpan.TicksPerMinute);
                        AddBehavior(r, RuleBook.Flood, st, t,
                            string.Format("สูงสุด {0} request ต่อนาที (เวลา {1:yyyy-MM-dd HH:mm}) จากทั้งหมด {2} request", max.Value, t, st.Total),
                            string.Format("Peak {0} requests/minute (at {1:yyyy-MM-dd HH:mm}) out of {2} requests", max.Value, t, st.Total));
                    }
                }
                st.PerMinute = null; // free memory
                st.LoginTimes = null;
            }
        }
    }

    // ------------------------------------------------------------------ HTML report
    public static class Report
    {
        static string H(string s) { return WebUtility.HtmlEncode(s ?? ""); }
        static string Trunc(string s, int n) { s = s ?? ""; return s.Length > n ? s.Substring(0, n) + "…" : s; }
        static string T(string th, string en) { return L.T(th, en); }
        static string Ts(DateTime? d) { return d.HasValue ? d.Value.ToString("yyyy-MM-dd HH:mm:ss") : "-"; }

        const string Css =
            "body{font-family:'Leelawadee UI',Tahoma,'Segoe UI',sans-serif;font-size:13px;margin:16px 20px;color:#222;background:#fff}" +
            "h1{font-size:21px;margin:0 0 4px}h2{font-size:16px;border-bottom:2px solid #dee2e6;padding-bottom:4px;margin-top:26px}h3{font-size:14px;margin:0 0 6px}" +
            "table{border-collapse:collapse;width:100%;margin:6px 0}th,td{border:1px solid #dee2e6;padding:5px 7px;text-align:left;vertical-align:top}" +
            "th{background:#f1f3f5}.v{padding:12px 16px;font-size:15px;font-weight:bold;margin:12px 0}" +
            ".v4{background:#a51111;color:#fff}.v3{background:#e8590c;color:#fff}.v2{background:#ffe066}.v0{background:#2f9e44;color:#fff}" +
            ".b{display:inline-block;padding:1px 7px;font-size:12px;font-weight:bold;white-space:nowrap}" +
            ".s4{background:#c92a2a;color:#fff}.s3{background:#f76707;color:#fff}.s2{background:#fcc419}.s1{background:#a5d8ff}.s0{background:#e9ecef}" +
            ".succ{color:#c92a2a;font-weight:bold}.mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all}" +
            ".muted{color:#6c757d}.box{display:inline-block;border:1px solid #dee2e6;padding:8px 14px;margin:4px 8px 4px 0;min-width:110px}" +
            ".box b{display:block;font-size:20px}.card{border:1px solid #dee2e6;padding:10px 14px;margin:10px 0}.lbl{font-weight:bold;color:#495057}";

        static void Head(StringBuilder sb, string title)
        {
            sb.Append("<!DOCTYPE html><html><head><meta charset='utf-8'><meta http-equiv='X-UA-Compatible' content='IE=edge'><title>")
              .Append(H(title)).Append("</title><style>").Append(Css).Append("</style></head><body>");
        }

        static string Badge(Sev s) { return "<span class='b s" + (int)s + "'>" + H(L.SevName(s)) + "</span>"; }

        static void Box(StringBuilder sb, string label, string value)
        {
            sb.Append("<div class='box'><span class='muted'>").Append(H(label)).Append("</span><b>").Append(H(value)).Append("</b></div>");
        }

        public static string Welcome()
        {
            var sb = new StringBuilder();
            Head(sb, "Log Attack Scanner");
            sb.Append("<h1>Log Attack Scanner</h1><div class='muted'>")
              .Append(H(T("ตรวจหาการโจมตีจาก log ของ Web Server (IIS / Apache / Nginx) ทำงาน offline ทั้งหมด ไม่ส่งข้อมูลออกนอกเครื่อง",
                          "Detect attacks in web server logs (IIS / Apache / Nginx). Runs fully offline; no data leaves this computer.")))
              .Append("</div><h2>").Append(H(T("วิธีใช้", "How to use"))).Append("</h2><ol>")
              .Append("<li>").Append(H(T("กด \"เปิดไฟล์ Log\" หรือ \"เปิดโฟลเดอร์\" หรือลากไฟล์/โฟลเดอร์มาวางที่หน้าต่างนี้", "Click \"Open log files\" or \"Open folder\", or drag files/folders onto this window"))).Append("</li>")
              .Append("<li>").Append(H(T("กด \"สแกน\"", "Click \"Scan\""))).Append("</li>")
              .Append("<li>").Append(H(T("ดูสรุปในแท็บนี้ ดูรายละเอียดทีละรายการในแท็บ \"รายการที่พบ\" (คลิกแถวเพื่อดูคำอธิบาย) และดู IP ผู้โจมตีในแท็บ \"IP\"",
                                         "Read the summary here, browse every hit in \"Findings\" (click a row for the explanation), and attackers in \"IPs\""))).Append("</li>")
              .Append("<li>").Append(H(T("ส่งออกรายงาน HTML หรือ CSV เพื่อส่งต่อทีม", "Export an HTML or CSV report to share with your team"))).Append("</li></ol>")
              .Append("<h2>").Append(H(T("รูปแบบ log ที่รองรับ", "Supported log formats"))).Append("</h2><ul>")
              .Append("<li>IIS W3C (").Append(H(T("อ่านจากบรรทัด #Fields อัตโนมัติ", "reads the #Fields header automatically"))).Append(")</li>")
              .Append("<li>Apache / Nginx Common &amp; Combined</li></ul>")
              .Append("<h2>").Append(H(T("ตรวจจับอะไรได้บ้าง", "What it detects"))).Append("</h2><ul>");
            foreach (var r in RuleBook.All)
                sb.Append("<li>").Append(Badge(r.Severity)).Append(" ").Append(H(r.Name)).Append("</li>");
            sb.Append("</ul><h2>").Append(H(T("ใช้แบบ command line", "Command line"))).Append("</h2><div class='mono'>")
              .Append("LogAttackScanner.exe --report [--en] report.html C:\\inetpub\\logs\\LogFiles\\W3SVC1</div>")
              .Append("</body></html>");
            return sb.ToString();
        }

        public static string Guide()
        {
            var sb = new StringBuilder();
            Head(sb, T("คู่มือประเภทการโจมตี", "Attack type guide"));
            sb.Append("<h1>").Append(H(T("คู่มือประเภทการโจมตี", "Attack type guide"))).Append("</h1>")
              .Append("<p>").Append(H(T("โปรแกรมตรวจแต่ละบรรทัดของ log ด้วยรูปแบบ (pattern) ของการโจมตีที่รู้จัก และวิเคราะห์พฤติกรรมของแต่ละ IP (ยิงถี่, เดารหัสผ่าน, 404 จำนวนมาก) จากนั้นประเมินผลจาก HTTP status ที่ server ตอบกลับ",
                  "Each log line is matched against known attack patterns, and each IP's behaviour is analysed (request rate, password guessing, many 404s). The outcome is judged from the HTTP status the server returned."))).Append("</p>");

            sb.Append("<h2>").Append(H(T("การอ่านผลลัพธ์ (Outcome)", "Reading the outcome"))).Append("</h2><table><tr><th>")
              .Append(H(T("ผลลัพธ์", "Outcome"))).Append("</th><th>").Append(H(T("ความหมาย", "Meaning"))).Append("</th></tr>");
            foreach (Outcome o in new[] { Outcome.Success, Outcome.ServerError, Outcome.Redirect, Outcome.Blocked, Outcome.Failed, Outcome.NA })
                sb.Append("<tr><td").Append(o == Outcome.Success ? " class='succ'" : "").Append(">").Append(H(L.OutName(o))).Append("</td><td>").Append(H(L.OutExplain(o))).Append("</td></tr>");
            sb.Append("</table>");

            sb.Append("<h2>").Append(H(T("ประเภทการโจมตีทั้งหมด", "All attack types"))).Append("</h2>");
            foreach (var r in RuleBook.All)
            {
                sb.Append("<div class='card'><h3>").Append(Badge(r.Severity)).Append(" ").Append(H(r.Name))
                  .Append(" <span class='muted'>(").Append(H(L.TH ? r.NameEN : r.NameTH)).Append(")</span></h3>")
                  .Append("<div><span class='lbl'>").Append(H(T("คืออะไร: ", "What: "))).Append("</span>").Append(H(r.Desc)).Append("</div>")
                  .Append("<div><span class='lbl'>").Append(H(T("ผลกระทบถ้าสำเร็จ: ", "Impact if successful: "))).Append("</span>").Append(H(r.Impact)).Append("</div>")
                  .Append("<div><span class='lbl'>").Append(H(T("วิธีป้องกัน/แก้ไข: ", "Prevention/Fix: "))).Append("</span>").Append(H(r.Fix)).Append("</div></div>");
            }

            sb.Append("<h2>").Append(H(T("ข้อจำกัด", "Limitations"))).Append("</h2><ul>")
              .Append("<li>").Append(H(T("Log ไม่บันทึก POST body การโจมตีที่ส่งใน body (เช่น SQL injection ในฟอร์ม login) จะตรวจไม่พบ", "Logs do not include POST bodies; attacks sent in the body (e.g. SQL injection in a login form) cannot be seen."))).Append("</li>")
              .Append("<li>").Append(H(T("การตรวจด้วย pattern อาจมีผลบวกลวง (false positive) ให้ตรวจบรรทัดดิบประกอบเสมอ", "Pattern matching can produce false positives; always review the raw line."))).Append("</li>")
              .Append("<li>").Append(H(T("เวลาใน IIS log เป็น UTC (เวลาไทย = UTC+7)", "IIS log times are UTC."))).Append("</li>")
              .Append("<li>").Append(H(T("ถ้ามี reverse proxy/load balancer ด้านหน้า c-ip อาจเป็น IP ของ proxy", "Behind a reverse proxy/load balancer, c-ip may be the proxy's IP."))).Append("</li></ul>");
            sb.Append("</body></html>");
            return sb.ToString();
        }

        public static string Build(ScanResult r)
        {
            var sb = new StringBuilder();
            Head(sb, T("รายงานตรวจสอบการโจมตี", "Attack Detection Report"));
            sb.Append("<h1>").Append(H(T("รายงานตรวจสอบการโจมตีจาก Web Server Log", "Web Server Log Attack Report"))).Append("</h1>")
              .Append("<div class='muted'>").Append(H(T("สร้างเมื่อ ", "Generated ") + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " • Log Attack Scanner 1.0")).Append("</div>");

            long hi = 0, hiSucc = 0, med = 0;
            foreach (var kv in r.Stats)
            {
                if (kv.Key.Severity >= Sev.High) { hi += kv.Value.Count; if (kv.Key.OutcomeRelevant) hiSucc += kv.Value.Success; }
                else if (kv.Key.Severity == Sev.Medium) med += kv.Value.Count;
            }
            string vc, vt;
            if (hiSucc > 0)
            {
                vc = "v4";
                vt = T("พบการโจมตีระดับสูง " + hiSucc + " รายการที่ server ตอบ 2xx อาจสำเร็จ ต้องตรวจสอบทันที",
                       hiSucc + " high-severity attack(s) got a 2xx response and may have succeeded. Investigate immediately.");
            }
            else if (hi > 0)
            {
                vc = "v3";
                vt = T("พบความพยายามโจมตีระดับสูง " + hi + " รายการ แต่ไม่พบสัญญาณว่าสำเร็จ (server ไม่ได้ตอบ 2xx)",
                       hi + " high-severity attack attempt(s) found, with no sign of success (no 2xx response).");
            }
            else if (med > 0)
            {
                vc = "v2";
                vt = T("พบความเสี่ยงระดับกลาง " + med + " รายการ ควรตรวจสอบ", med + " medium-severity finding(s) worth reviewing.");
            }
            else
            {
                vc = "v0";
                vt = T("ไม่พบการโจมตีที่ชัดเจน", "No clear attacks found.");
            }
            sb.Append("<div class='v ").Append(vc).Append("'>").Append(H(vt)).Append("</div>");
            if (r.Cancelled) sb.Append("<p class='succ'>").Append(H(T("หมายเหตุ: การสแกนถูกหยุดกลางคัน ผลลัพธ์ไม่ครบ", "Note: the scan was stopped; results are incomplete."))).Append("</p>");
            if (r.Truncated) sb.Append("<p class='succ'>").Append(H(T("หมายเหตุ: รายการมีมากเกิน " + Scanner.MaxStored + " รายการ ตารางรายละเอียดแสดงไม่ครบ (ตัวเลขสรุปยังถูกต้อง)",
                "Note: more than " + Scanner.MaxStored + " findings; detail lists are truncated (summary counts are complete)."))).Append("</p>");

            Box(sb, T("ไฟล์", "Files"), r.Files.Count.ToString("N0"));
            Box(sb, T("บรรทัดทั้งหมด", "Lines"), r.Lines.ToString("N0"));
            Box(sb, T("Request ที่อ่านได้", "Requests parsed"), r.Parsed.ToString("N0"));
            Box(sb, T("IP ทั้งหมด", "Unique IPs"), r.Ips.Count.ToString("N0"));
            Box(sb, T("IP ที่โจมตี", "Attacking IPs"), r.Ips.Values.Count(x => x.Rules.Any(ru => ru.Severity >= Sev.Low && ru != RuleBook.Pii)).ToString("N0"));
            Box(sb, T("รายการที่พบ", "Findings"), r.TotalFindings.ToString("N0"));
            sb.Append("<div class='muted'>").Append(H(T("ช่วงเวลาใน log: ", "Log time range: ") + Ts(r.First) + " → " + Ts(r.Last)
                + T(" (IIS เป็นเวลา UTC)", " (IIS times are UTC)") + " • " + T("ใช้เวลาสแกน ", "Scan time ") + r.Elapsed.TotalSeconds.ToString("0.0") + "s")).Append("</div>");

            // category table
            var cats = r.Stats.OrderByDescending(kv => kv.Key.Severity).ThenByDescending(kv => kv.Value.Count).ToList();
            sb.Append("<h2>").Append(H(T("สรุปตามประเภทการโจมตี", "Summary by attack type"))).Append("</h2>");
            if (cats.Count == 0) sb.Append("<p>").Append(H(T("ไม่พบรายการ", "Nothing found"))).Append("</p>");
            else
            {
                sb.Append("<table><tr><th>").Append(H(T("ระดับ", "Severity"))).Append("</th><th>").Append(H(T("ประเภท", "Type")))
                  .Append("</th><th>").Append(H(T("จำนวน", "Hits"))).Append("</th><th>").Append(H(T("อาจสำเร็จ (2xx)", "Possibly succeeded (2xx)")))
                  .Append("</th><th>IP</th><th>").Append(H(T("คำอธิบาย / ผลกระทบ / วิธีแก้", "Explanation / Impact / Fix"))).Append("</th></tr>");
                foreach (var kv in cats)
                {
                    var ru = kv.Key;
                    sb.Append("<tr><td>").Append(Badge(ru.Severity)).Append("</td><td><b>").Append(H(ru.Name)).Append("</b></td><td>")
                      .Append(kv.Value.Count.ToString("N0")).Append("</td><td").Append(ru.OutcomeRelevant && kv.Value.Success > 0 ? " class='succ'" : "").Append(">")
                      .Append(ru.OutcomeRelevant ? kv.Value.Success.ToString("N0") : "-").Append("</td><td>").Append(kv.Value.Ips.Count.ToString("N0"))
                      .Append("</td><td>").Append(H(ru.Desc)).Append("<br><span class='lbl'>").Append(H(T("ผลกระทบ: ", "Impact: "))).Append("</span>").Append(H(ru.Impact))
                      .Append("<br><span class='lbl'>").Append(H(T("วิธีแก้: ", "Fix: "))).Append("</span>").Append(H(ru.Fix)).Append("</td></tr>");
                }
                sb.Append("</table>");
            }

            // possibly succeeded
            var succ = r.Findings.Where(f => f.Outcome == Outcome.Success && f.Rule.Severity >= Sev.Medium).Take(300).ToList();
            sb.Append("<h2>").Append(H(T("รายการที่อาจสำเร็จ (server ตอบ 2xx)", "Possibly successful (server answered 2xx)"))).Append("</h2>");
            if (succ.Count == 0) sb.Append("<p>").Append(H(T("ไม่พบ", "None"))).Append("</p>");
            else
            {
                sb.Append("<table><tr><th>").Append(H(T("เวลา", "Time"))).Append("</th><th>IP</th><th>").Append(H(T("ประเภท", "Type")))
                  .Append("</th><th>Status</th><th>URL</th></tr>");
                foreach (var f in succ)
                    sb.Append("<tr><td>").Append(H(Ts(f.Time))).Append("</td><td>").Append(H(f.Ip)).Append("</td><td>").Append(Badge(f.Rule.Severity)).Append(" ")
                      .Append(H(f.Rule.Name)).Append("</td><td class='succ'>").Append(f.Status).Append("</td><td class='mono'>").Append(H(Trunc(f.Url, 300))).Append("</td></tr>");
                sb.Append("</table>");
            }

            // top IPs
            var ips = r.Ips.Values.Where(x => x.MaxSev >= (int)Sev.Low)
                .OrderByDescending(x => x.Success).ThenByDescending(x => x.MaxSev).ThenByDescending(x => x.AttackLines).Take(30).ToList();
            sb.Append("<h2>").Append(H(T("IP ที่น่าสงสัย (สูงสุด 30)", "Suspicious IPs (top 30)"))).Append("</h2>");
            if (ips.Count == 0) sb.Append("<p>").Append(H(T("ไม่พบ", "None"))).Append("</p>");
            else
            {
                sb.Append("<table><tr><th>IP</th><th>").Append(H(T("ประเภท IP", "IP type"))).Append("</th><th>").Append(H(T("Request ทั้งหมด", "Requests")))
                  .Append("</th><th>").Append(H(T("บรรทัดที่โจมตี", "Attack lines"))).Append("</th><th>").Append(H(T("อาจสำเร็จ", "Possibly succeeded")))
                  .Append("</th><th>").Append(H(T("ประเภทการโจมตี", "Attack types"))).Append("</th><th>").Append(H(T("ช่วงเวลา", "Seen"))).Append("</th></tr>");
                foreach (var x in ips)
                    sb.Append("<tr><td class='mono'>").Append(H(x.Ip)).Append("</td><td>").Append(H(x.Internal ? T("ภายใน", "Internal") : T("ภายนอก", "External")))
                      .Append("</td><td>").Append(x.Total.ToString("N0")).Append("</td><td>").Append(x.AttackLines.ToString("N0")).Append("</td><td")
                      .Append(x.Success > 0 ? " class='succ'" : "").Append(">").Append(x.Success.ToString("N0")).Append("</td><td>")
                      .Append(Badge((Sev)x.MaxSev)).Append(" ").Append(H(x.RuleNames())).Append("</td><td>").Append(H(Ts(x.First) + " → " + Ts(x.Last))).Append("</td></tr>");
                sb.Append("</table>");
            }

            // samples
            sb.Append("<h2>").Append(H(T("ตัวอย่างบรรทัด log ของแต่ละประเภท", "Sample log lines per type"))).Append("</h2>");
            foreach (var g in r.Findings.GroupBy(f => f.Rule).OrderByDescending(g => g.Key.Severity))
            {
                sb.Append("<h3>").Append(Badge(g.Key.Severity)).Append(" ").Append(H(g.Key.Name)).Append("</h3><table>");
                foreach (var f in g.Take(5))
                {
                    sb.Append("<tr><td style='width:140px'>").Append(H(Ts(f.Time))).Append("<br>").Append(H(f.Ip)).Append("</td><td>");
                    if (f.Behavior) sb.Append(H(f.Detail));
                    else
                    {
                        sb.Append("<span").Append(f.Outcome == Outcome.Success ? " class='succ'" : "").Append(">").Append(H(L.OutName(f.Outcome))).Append("</span> ")
                          .Append(H(f.Method)).Append(" <span class='mono'>").Append(H(Trunc(f.Url, 400))).Append("</span>");
                        if (f.Detail.Length > 0) sb.Append("<br><span class='succ'>").Append(H(f.Detail)).Append("</span>");
                        if (f.Ua.Length > 0) sb.Append("<br><span class='muted'>UA: ").Append(H(Trunc(f.Ua, 200))).Append("</span>");
                    }
                    sb.Append("</td></tr>");
                }
                sb.Append("</table>");
            }

            sb.Append("<h2>").Append(H(T("ไฟล์ที่สแกน (" + r.FileStats.Count + " ไฟล์)", "Files scanned (" + r.FileStats.Count + ")"))).Append("</h2>")
              .Append("<table><tr><th>").Append(H(T("ไฟล์", "File"))).Append("</th><th>").Append(H(T("บรรทัด", "Lines"))).Append("</th><th>")
              .Append(H(T("Request ที่อ่านได้", "Parsed"))).Append("</th><th>").Append(H(T("รายการที่พบ", "Findings"))).Append("</th><th>")
              .Append(H(T("อาจสำเร็จ", "Possibly succeeded"))).Append("</th><th>").Append(H(T("ช่วงเวลา", "Time range"))).Append("</th></tr>");
            foreach (var fs in r.FileStats.Take(1000))
            {
                sb.Append("<tr><td class='mono'>").Append(H(fs.Path));
                if (fs.Error.Length > 0) sb.Append("<br><span class='succ'>").Append(H(T("อ่านไม่ได้: ", "Read error: ") + fs.Error)).Append("</span>");
                else if (fs.Lines > 0 && fs.Parsed == 0) sb.Append("<br><span class='muted'>").Append(H(T("ไม่พบรูปแบบ log ที่รองรับ", "No supported log format found"))).Append("</span>");
                sb.Append("</td><td>").Append(fs.Lines.ToString("N0")).Append("</td><td>").Append(fs.Parsed.ToString("N0")).Append("</td><td>")
                  .Append(fs.Findings.ToString("N0")).Append("</td><td").Append(fs.Success > 0 ? " class='succ'" : "").Append(">").Append(fs.Success.ToString("N0"))
                  .Append("</td><td>").Append(H(Ts(fs.First) + " → " + Ts(fs.Last))).Append("</td></tr>");
            }
            sb.Append("</table><p class='muted'>").Append(H(T("ผลนี้มาจากการตรวจด้วย pattern อาจมี false positive และ log ไม่บันทึก POST body ให้ใช้ประกอบการตรวจสอบ ไม่ใช่ข้อสรุปสุดท้าย",
                "Results come from pattern matching and may include false positives; logs do not record POST bodies. Use this as a triage aid, not a final verdict."))).Append("</p>");
            sb.Append("</body></html>");
            return sb.ToString();
        }
    }

    // ------------------------------------------------------------------ UI
    public class MainForm : Form
    {
        float S = 1f;
        public int StartTab; // --tab N: tab to show after the first scan
        int Sc(int v) { return (int)Math.Round(v * S); }

        ToolStrip ts;
        ToolStripButton btnOpen, btnFolder, btnScan, btnStop, btnHtml, btnCsv;
        ToolStripLabel lblFiles, lblLang;
        ToolStripComboBox cbLang;
        TabControl tabs;
        TabPage tpSum, tpFind, tpIp, tpGuide;
        WebBrowser wbSum, wbGuide;
        Label lSev, lRule, lOut, lIp, lSearch, lCount, lIpHint;
        ComboBox cbSev, cbRule, cbOut;
        TextBox tbIp, tbSearch;
        Button btnClear;
        DataGridView gridF, gridIp;
        RichTextBox rtDetail;
        SplitContainer split;
        StatusStrip ss;
        ToolStripStatusLabel slStatus;
        ToolStripProgressBar pb;
        System.Windows.Forms.Timer filterTimer;
        Font fNormal, fBold, fHead;

        readonly List<string> files = new List<string>();
        ScanResult result;
        List<Finding> view = new List<Finding>();
        List<IpStat> ipView = new List<IpStat>();
        List<Rule> ruleChoices = new List<Rule>();
        Scanner scanner;
        bool busy, suppress, autoScan;
        int fSortCol = -1, ipSortCol = -1;
        bool fSortAsc = true, ipSortAsc = true;

        static Font UiFont(float size, FontStyle st)
        {
            foreach (var name in new[] { "Leelawadee UI", "Tahoma" })
            {
                using (var ff = new Font(name, size)) if (ff.Name == name) return new Font(name, size, st);
            }
            return new Font(FontFamily.GenericSansSerif, size, st);
        }

        public MainForm(IList<string> initial)
        {
            using (var g = CreateGraphics()) S = g.DpiX / 96f;
            fNormal = UiFont(9.5f, FontStyle.Regular);
            fBold = UiFont(9.5f, FontStyle.Bold);
            fHead = UiFont(12f, FontStyle.Bold);
            Font = UiFont(9f, FontStyle.Regular);
            Text = "Log Attack Scanner";
            Icon = SystemIcons.Shield;
            AutoScaleMode = AutoScaleMode.None;
            Size = new Size(Sc(1300), Sc(820));
            MinimumSize = new Size(Sc(900), Sc(560));
            StartPosition = FormStartPosition.CenterScreen;
            AllowDrop = true;
            DragEnter += (s, e) => { if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy; };
            DragDrop += (s, e) =>
            {
                var paths = e.Data.GetData(DataFormats.FileDrop) as string[];
                if (paths != null) AddFiles(paths, true);
            };

            // toolbar
            ts = new ToolStrip();
            ts.GripStyle = ToolStripGripStyle.Hidden;
            ts.Padding = new Padding(Sc(4), Sc(3), Sc(4), Sc(3));
            ts.RenderMode = ToolStripRenderMode.System;
            btnOpen = TB(); btnOpen.Click += (s, e) => OpenFiles();
            btnFolder = TB(); btnFolder.Click += (s, e) => OpenFolder();
            btnScan = TB(); btnScan.Font = new Font(Font, FontStyle.Bold); btnScan.Click += (s, e) => StartScan();
            btnStop = TB(); btnStop.Enabled = false; btnStop.Click += (s, e) => { if (scanner != null) scanner.Cancel = true; };
            btnHtml = TB(); btnHtml.Enabled = false; btnHtml.Click += (s, e) => ExportHtml();
            btnCsv = TB(); btnCsv.Enabled = false; btnCsv.Click += (s, e) => ExportCsv();
            lblFiles = new ToolStripLabel();
            cbLang = new ToolStripComboBox();
            cbLang.DropDownStyle = ComboBoxStyle.DropDownList;
            cbLang.Items.AddRange(new object[] { "ไทย", "English" });
            cbLang.SelectedIndex = L.TH ? 0 : 1;
            cbLang.Alignment = ToolStripItemAlignment.Right;
            cbLang.SelectedIndexChanged += (s, e) => { L.TH = cbLang.SelectedIndex == 0; ApplyLang(); };
            lblLang = new ToolStripLabel("ภาษา / Language:");
            lblLang.Alignment = ToolStripItemAlignment.Right;
            ts.Items.AddRange(new ToolStripItem[] { btnOpen, btnFolder, new ToolStripSeparator(), btnScan, btnStop, new ToolStripSeparator(),
                btnHtml, btnCsv, new ToolStripSeparator(), lblFiles, cbLang, lblLang });

            // tabs
            tabs = new TabControl();
            tabs.Dock = DockStyle.Fill;
            tabs.Padding = new Point(Sc(12), Sc(4));
            tpSum = new TabPage(); tpFind = new TabPage(); tpIp = new TabPage(); tpGuide = new TabPage();
            tabs.TabPages.AddRange(new[] { tpSum, tpFind, tpIp, tpGuide });

            wbSum = NewBrowser(); tpSum.Controls.Add(wbSum);
            wbGuide = NewBrowser(); tpGuide.Controls.Add(wbGuide);

            BuildFindingsTab();
            BuildIpTab();

            ss = new StatusStrip();
            slStatus = new ToolStripStatusLabel();
            slStatus.Spring = true;
            slStatus.TextAlign = ContentAlignment.MiddleLeft;
            pb = new ToolStripProgressBar();
            pb.Size = new Size(Sc(220), Sc(16));
            pb.Visible = false;
            ss.Items.AddRange(new ToolStripItem[] { slStatus, pb });

            Controls.Add(tabs);
            Controls.Add(ts);
            Controls.Add(ss);

            filterTimer = new System.Windows.Forms.Timer();
            filterTimer.Interval = 350;
            filterTimer.Tick += (s, e) => { filterTimer.Stop(); ApplyFilter(); };

            Load += (s, e) =>
            {
                split.SplitterDistance = Math.Max(Sc(150), split.Height * 58 / 100);
                if (autoScan) StartScan();
            };
            FormClosing += (s, e) => { if (scanner != null) scanner.Cancel = true; };

            ApplyLang();
            if (initial != null && initial.Count > 0) { AddFiles(initial, false); autoScan = files.Count > 0; }
        }

        ToolStripButton TB()
        {
            var b = new ToolStripButton();
            b.DisplayStyle = ToolStripItemDisplayStyle.Text;
            b.Padding = new Padding(Sc(4), Sc(2), Sc(4), Sc(2));
            return b;
        }

        WebBrowser NewBrowser()
        {
            var w = new WebBrowser();
            w.Dock = DockStyle.Fill;
            w.ScriptErrorsSuppressed = true;
            w.IsWebBrowserContextMenuEnabled = true;
            w.AllowWebBrowserDrop = false;
            w.WebBrowserShortcutsEnabled = true;
            return w;
        }

        Label Lbl()
        {
            var l = new Label();
            l.AutoSize = true;
            l.Margin = new Padding(Sc(8), Sc(7), Sc(2), 0);
            return l;
        }

        ComboBox Combo(int w)
        {
            var c = new ComboBox();
            c.DropDownStyle = ComboBoxStyle.DropDownList;
            c.Width = Sc(w);
            c.Margin = new Padding(0, Sc(3), 0, Sc(3));
            c.SelectedIndexChanged += (s, e) => { if (!suppress) ApplyFilter(); };
            return c;
        }

        DataGridView NewGrid()
        {
            var g = new DataGridView();
            g.Dock = DockStyle.Fill;
            g.VirtualMode = true;
            g.ReadOnly = true;
            g.AllowUserToAddRows = false;
            g.AllowUserToDeleteRows = false;
            g.AllowUserToResizeRows = false;
            g.RowHeadersVisible = false;
            g.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            g.MultiSelect = false;
            g.BackgroundColor = Color.White;
            g.BorderStyle = BorderStyle.None;
            g.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize;
            g.RowTemplate.Height = Sc(23);
            g.DefaultCellStyle.WrapMode = DataGridViewTriState.False;
            g.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(248, 249, 250);
            typeof(DataGridView).GetProperty("DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic).SetValue(g, true, null);
            return g;
        }

        void AddCol(DataGridView g, int w)
        {
            var c = new DataGridViewTextBoxColumn();
            c.Width = Sc(w);
            c.SortMode = DataGridViewColumnSortMode.Programmatic;
            g.Columns.Add(c);
        }

        void BuildFindingsTab()
        {
            var filter = new FlowLayoutPanel();
            filter.Dock = DockStyle.Top;
            filter.AutoSize = true;
            filter.WrapContents = true;
            filter.Padding = new Padding(Sc(2));
            lSev = Lbl(); cbSev = Combo(130);
            lRule = Lbl(); cbRule = Combo(300);
            lOut = Lbl(); cbOut = Combo(170);
            lIp = Lbl(); tbIp = new TextBox(); tbIp.Width = Sc(130); tbIp.Margin = new Padding(0, Sc(3), 0, Sc(3));
            lSearch = Lbl(); tbSearch = new TextBox(); tbSearch.Width = Sc(180); tbSearch.Margin = new Padding(0, Sc(3), 0, Sc(3));
            tbIp.TextChanged += (s, e) => { filterTimer.Stop(); filterTimer.Start(); };
            tbSearch.TextChanged += (s, e) => { filterTimer.Stop(); filterTimer.Start(); };
            btnClear = new Button(); btnClear.AutoSize = true; btnClear.Margin = new Padding(Sc(8), Sc(2), 0, Sc(2));
            btnClear.Click += (s, e) =>
            {
                suppress = true;
                cbSev.SelectedIndex = 0; cbRule.SelectedIndex = 0; cbOut.SelectedIndex = 0; tbIp.Text = ""; tbSearch.Text = "";
                suppress = false;
                filterTimer.Stop();
                ApplyFilter();
            };
            lCount = Lbl(); lCount.Font = new Font(Font, FontStyle.Bold);
            filter.Controls.AddRange(new Control[] { lSev, cbSev, lRule, cbRule, lOut, cbOut, lIp, tbIp, lSearch, tbSearch, btnClear, lCount });

            gridF = NewGrid();
            int[] widths = { 70, 150, 135, 115, 230, 55, 50, 480, 220, 150 };
            foreach (var w in widths) AddCol(gridF, w);
            gridF.CellValueNeeded += (s, e) => { if (e.RowIndex < view.Count) e.Value = FCell(view[e.RowIndex], e.ColumnIndex); };
            gridF.CellFormatting += GridF_CellFormatting;
            gridF.SelectionChanged += (s, e) => ShowDetail();
            gridF.ColumnHeaderMouseClick += (s, e) =>
            {
                if (fSortCol == e.ColumnIndex) fSortAsc = !fSortAsc; else { fSortCol = e.ColumnIndex; fSortAsc = e.ColumnIndex >= 2; }
                SortFindings();
                RefreshFindingsGrid();
            };

            rtDetail = new RichTextBox();
            rtDetail.Dock = DockStyle.Fill;
            rtDetail.ReadOnly = true;
            rtDetail.BackColor = Color.White;
            rtDetail.BorderStyle = BorderStyle.None;
            rtDetail.Font = fNormal;
            rtDetail.DetectUrls = false;

            split = new SplitContainer();
            split.Dock = DockStyle.Fill;
            split.Orientation = Orientation.Horizontal;
            split.SplitterWidth = Sc(6);
            split.Panel1.Controls.Add(gridF);
            var pad = new Panel(); pad.Dock = DockStyle.Fill; pad.Padding = new Padding(Sc(10), Sc(6), Sc(6), Sc(6)); pad.BackColor = Color.White;
            pad.Controls.Add(rtDetail);
            split.Panel2.Controls.Add(pad);

            tpFind.Controls.Add(split);
            tpFind.Controls.Add(filter);
        }

        void BuildIpTab()
        {
            gridIp = NewGrid();
            int[] widths = { 140, 80, 100, 100, 100, 90, 420, 140, 140 };
            foreach (var w in widths) AddCol(gridIp, w);
            gridIp.CellValueNeeded += (s, e) => { if (e.RowIndex < ipView.Count) e.Value = IpCell(ipView[e.RowIndex], e.ColumnIndex); };
            gridIp.CellFormatting += (s, e) =>
            {
                if (e.RowIndex >= ipView.Count) return;
                var x = ipView[e.RowIndex];
                if (e.ColumnIndex == 5 && x.MaxSev >= 0)
                {
                    e.CellStyle.BackColor = L.SevColor((Sev)x.MaxSev);
                    e.CellStyle.ForeColor = L.SevFore((Sev)x.MaxSev);
                }
                if (e.ColumnIndex == 4 && x.Success > 0) { e.CellStyle.ForeColor = Color.FromArgb(201, 42, 42); e.CellStyle.Font = fBold; }
            };
            gridIp.CellDoubleClick += (s, e) =>
            {
                if (e.RowIndex < 0 || e.RowIndex >= ipView.Count) return;
                suppress = true;
                cbSev.SelectedIndex = 0; cbRule.SelectedIndex = 0; cbOut.SelectedIndex = 0; tbSearch.Text = "";
                tbIp.Text = ipView[e.RowIndex].Ip;
                suppress = false;
                filterTimer.Stop();
                ApplyFilter();
                tabs.SelectedTab = tpFind;
            };
            gridIp.ColumnHeaderMouseClick += (s, e) =>
            {
                if (ipSortCol == e.ColumnIndex) ipSortAsc = !ipSortAsc; else { ipSortCol = e.ColumnIndex; ipSortAsc = e.ColumnIndex == 0 || e.ColumnIndex >= 7; }
                SortIps();
                gridIp.Invalidate();
            };
            lIpHint = new Label();
            lIpHint.Dock = DockStyle.Top;
            lIpHint.AutoSize = false;
            lIpHint.Height = Sc(26);
            lIpHint.TextAlign = ContentAlignment.MiddleLeft;
            lIpHint.Padding = new Padding(Sc(6), 0, 0, 0);
            tpIp.Controls.Add(gridIp);
            tpIp.Controls.Add(lIpHint);
        }

        // ---------- language
        void ApplyLang()
        {
            suppress = true;
            btnOpen.Text = L.T("เปิดไฟล์ Log", "Open log files");
            btnFolder.Text = L.T("เปิดโฟลเดอร์", "Open folder");
            btnScan.Text = L.T("สแกน", "Scan");
            btnStop.Text = L.T("หยุด", "Stop");
            btnHtml.Text = L.T("ส่งออก HTML", "Export HTML");
            btnCsv.Text = L.T("ส่งออก CSV", "Export CSV");
            UpdateFilesLabel();
            tpSum.Text = L.T("สรุปผล", "Summary");
            tpFind.Text = L.T("รายการที่พบ", "Findings");
            tpIp.Text = L.T("IP", "IPs");
            tpGuide.Text = L.T("คู่มือการโจมตี", "Attack guide");
            lSev.Text = L.T("ระดับ:", "Severity:");
            lRule.Text = L.T("ประเภท:", "Type:");
            lOut.Text = L.T("ผลลัพธ์:", "Outcome:");
            lIp.Text = "IP:";
            lSearch.Text = L.T("ค้นหา URL:", "Search URL:");
            btnClear.Text = L.T("ล้างตัวกรอง", "Clear filters");
            lIpHint.Text = L.T("ดับเบิลคลิก IP เพื่อดูรายการทั้งหมดของ IP นั้น • คลิกหัวคอลัมน์เพื่อเรียงลำดับ",
                               "Double-click an IP to see all of its findings • Click a column header to sort");

            string[] fh = { L.T("ระดับ", "Severity"), L.T("ผลลัพธ์", "Outcome"), L.T("เวลา", "Time"), "IP", L.T("ประเภทการโจมตี", "Attack type"),
                            "Method", "Status", L.T("URL / รายละเอียด", "URL / Detail"), "User-Agent", L.T("ไฟล์:บรรทัด", "File:Line") };
            for (int i = 0; i < fh.Length; i++) gridF.Columns[i].HeaderText = fh[i];
            string[] ih = { "IP", L.T("ประเภท", "Type"), L.T("Request ทั้งหมด", "Requests"), L.T("บรรทัดที่โจมตี", "Attack lines"),
                            L.T("อาจสำเร็จ", "Possibly succeeded"), L.T("ระดับสูงสุด", "Max severity"), L.T("ประเภทการโจมตี", "Attack types"),
                            L.T("พบครั้งแรก", "First seen"), L.T("พบล่าสุด", "Last seen") };
            for (int i = 0; i < ih.Length; i++) gridIp.Columns[i].HeaderText = ih[i];

            int si = Math.Max(0, cbSev.SelectedIndex);
            cbSev.Items.Clear();
            cbSev.Items.AddRange(new object[] { L.T("ทั้งหมด", "All"), L.SevName(Sev.Critical), L.T("สูงขึ้นไป", "High +"),
                L.T("กลางขึ้นไป", "Medium +"), L.T("ต่ำขึ้นไป (ซ่อน Info)", "Low + (hide Info)") });
            cbSev.SelectedIndex = si;

            int oi = Math.Max(0, cbOut.SelectedIndex);
            cbOut.Items.Clear();
            cbOut.Items.Add(L.T("ทั้งหมด", "All"));
            foreach (Outcome o in OutChoices) cbOut.Items.Add(L.OutName(o));
            cbOut.SelectedIndex = oi;

            RebuildRuleCombo();
            suppress = false;

            wbSum.DocumentText = result == null ? Report.Welcome() : Report.Build(result);
            wbGuide.DocumentText = Report.Guide();
            gridF.Invalidate();
            gridIp.Invalidate();
            UpdateCountLabel();
            ShowDetail();
            if (!busy) slStatus.Text = result == null ? L.T("พร้อม — ลากไฟล์ log มาวางได้เลย", "Ready — drop log files here") : StatusText();
        }

        static readonly Outcome[] OutChoices = { Outcome.Success, Outcome.ServerError, Outcome.Redirect, Outcome.Blocked, Outcome.Failed, Outcome.NA };

        void RebuildRuleCombo()
        {
            Rule sel = (cbRule.SelectedIndex > 0 && cbRule.SelectedIndex - 1 < ruleChoices.Count) ? ruleChoices[cbRule.SelectedIndex - 1] : null;
            cbRule.Items.Clear();
            cbRule.Items.Add(L.T("ทุกประเภท", "All types"));
            ruleChoices = result == null ? new List<Rule>()
                : result.Stats.OrderByDescending(kv => kv.Key.Severity).ThenByDescending(kv => kv.Value.Count).Select(kv => kv.Key).ToList();
            foreach (var r in ruleChoices)
                cbRule.Items.Add("[" + L.SevName(r.Severity) + "] " + r.Name + " (" + result.Stats[r].Count.ToString("N0") + ")");
            int idx = sel == null ? -1 : ruleChoices.IndexOf(sel);
            cbRule.SelectedIndex = idx < 0 ? 0 : idx + 1;
        }

        void UpdateFilesLabel()
        {
            lblFiles.Text = files.Count == 0 ? L.T("ยังไม่ได้เลือกไฟล์", "No files selected")
                : L.T("เลือกแล้ว " + files.Count + " ไฟล์", files.Count + " file(s) selected");
            lblFiles.ToolTipText = string.Join("\n", files.Take(30).ToArray()) + (files.Count > 30 ? "\n..." : "");
        }

        string StatusText()
        {
            if (result == null) return "";
            return L.T(string.Format("สแกน {0:N0} บรรทัด จาก {1} ไฟล์ ใน {2:0.0} วินาที • พบ {3:N0} รายการ", result.Lines, result.Files.Count, result.Elapsed.TotalSeconds, result.TotalFindings),
                       string.Format("Scanned {0:N0} lines in {1} file(s) in {2:0.0}s • {3:N0} findings", result.Lines, result.Files.Count, result.Elapsed.TotalSeconds, result.TotalFindings))
                   + (result.Cancelled ? L.T(" (หยุดกลางคัน)", " (stopped)") : "");
        }

        // ---------- files
        void AddFiles(IEnumerable<string> paths, bool replace)
        {
            var list = Scanner.Expand(paths);
            if (list.Count == 0)
            {
                MessageBox.Show(this, L.T("ไม่พบไฟล์ .log หรือ .txt", "No .log or .txt files found"), Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (replace) files.Clear();
            foreach (var f in list) if (!files.Contains(f, StringComparer.OrdinalIgnoreCase)) files.Add(f);
            UpdateFilesLabel();
            slStatus.Text = L.T("เลือก " + files.Count + " ไฟล์ — กด สแกน", files.Count + " file(s) — click Scan");
        }

        void OpenFiles()
        {
            using (var d = new OpenFileDialog())
            {
                d.Multiselect = true;
                d.Title = L.T("เลือกไฟล์ log", "Select log files");
                d.Filter = L.T("ไฟล์ Log (*.log;*.txt)|*.log;*.txt|ทุกไฟล์ (*.*)|*.*", "Log files (*.log;*.txt)|*.log;*.txt|All files (*.*)|*.*");
                if (Directory.Exists(@"C:\inetpub\logs\LogFiles")) d.InitialDirectory = @"C:\inetpub\logs\LogFiles";
                if (d.ShowDialog(this) == DialogResult.OK) AddFiles(d.FileNames, true);
            }
        }

        void OpenFolder()
        {
            using (var d = new FolderBrowserDialog())
            {
                d.Description = L.T("เลือกโฟลเดอร์ที่มีไฟล์ log (รวมโฟลเดอร์ย่อย)", "Select a folder containing log files (subfolders included)");
                if (Directory.Exists(@"C:\inetpub\logs\LogFiles")) d.SelectedPath = @"C:\inetpub\logs\LogFiles";
                if (d.ShowDialog(this) == DialogResult.OK) AddFiles(new[] { d.SelectedPath }, true);
            }
        }

        // ---------- scan
        void SetBusy(bool b)
        {
            busy = b;
            btnOpen.Enabled = btnFolder.Enabled = btnScan.Enabled = !b;
            btnStop.Enabled = b;
            btnHtml.Enabled = btnCsv.Enabled = !b && result != null;
            pb.Visible = b;
            AllowDrop = !b;
            UseWaitCursor = false;
        }

        void StartScan()
        {
            if (busy) return;
            if (files.Count == 0) { OpenFiles(); if (files.Count == 0) return; }
            scanner = new Scanner();
            scanner.OnProgress = (pct, msg) =>
            {
                try
                {
                    BeginInvoke(new Action(() =>
                    {
                        pb.Value = Math.Max(0, Math.Min(100, pct));
                        slStatus.Text = L.T("กำลังสแกน ", "Scanning ") + pct + "%  " + msg;
                    }));
                }
                catch { }
            };
            SetBusy(true);
            pb.Value = 0;
            var list = files.ToList();
            var sc = scanner;
            var th = new Thread(() =>
            {
                ScanResult res = null;
                Exception err = null;
                try { res = sc.Run(list); } catch (Exception ex) { err = ex; }
                try { BeginInvoke(new Action(() => ScanDone(res, err))); } catch { }
            });
            th.IsBackground = true;
            th.Start();
        }

        void ScanDone(ScanResult res, Exception err)
        {
            if (err != null)
            {
                SetBusy(false);
                MessageBox.Show(this, err.ToString(), Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            result = res;
            SetBusy(false);
            suppress = true;
            cbSev.SelectedIndex = 0; cbOut.SelectedIndex = 0; tbIp.Text = ""; tbSearch.Text = "";
            RebuildRuleCombo();
            cbRule.SelectedIndex = 0;
            suppress = false;
            fSortCol = -1; ipSortCol = -1;
            foreach (DataGridViewColumn c in gridF.Columns) c.HeaderCell.SortGlyphDirection = SortOrder.None;
            foreach (DataGridViewColumn c in gridIp.Columns) c.HeaderCell.SortGlyphDirection = SortOrder.None;
            ipView = result.Ips.Values.ToList();
            SortIps();
            gridIp.RowCount = 0;
            gridIp.RowCount = ipView.Count;
            ApplyFilter();
            wbSum.DocumentText = Report.Build(result);
            tabs.SelectedIndex = (StartTab >= 0 && StartTab < tabs.TabCount) ? StartTab : 0;
            StartTab = 0;
            slStatus.Text = StatusText();
        }

        // ---------- findings grid
        object FCell(Finding f, int c)
        {
            switch (c)
            {
                case 0: return L.SevName(f.Rule.Severity);
                case 1: return L.OutName(f.Outcome);
                case 2: return f.Time.HasValue ? f.Time.Value.ToString("yyyy-MM-dd HH:mm:ss") : "";
                case 3: return f.Ip;
                case 4: return f.Rule.Name;
                case 5: return f.Method;
                case 6: return f.Status == 0 ? "" : f.Status.ToString();
                case 7: return f.Behavior ? f.Detail : (f.Url.Length > 500 ? f.Url.Substring(0, 500) + "…" : f.Url);
                case 8: return f.Ua;
                case 9: return f.Line > 0 ? Path.GetFileName(f.File) + ":" + f.Line : "";
            }
            return "";
        }

        void GridF_CellFormatting(object sender, DataGridViewCellFormattingEventArgs e)
        {
            if (e.RowIndex >= view.Count) return;
            var f = view[e.RowIndex];
            if (e.ColumnIndex == 0)
            {
                e.CellStyle.BackColor = L.SevColor(f.Rule.Severity);
                e.CellStyle.ForeColor = L.SevFore(f.Rule.Severity);
                e.CellStyle.SelectionBackColor = e.CellStyle.BackColor;
                e.CellStyle.SelectionForeColor = e.CellStyle.ForeColor;
            }
            else if (e.ColumnIndex == 1 && f.Outcome == Outcome.Success)
            {
                e.CellStyle.ForeColor = Color.FromArgb(201, 42, 42);
                e.CellStyle.Font = fBold;
            }
        }

        bool MatchIp(string have, string want)
        {
            IPAddress a;
            if (IPAddress.TryParse(want, out a) && want.Count(ch => ch == '.') == 3) return have == want;
            return have.IndexOf(want, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        void ApplyFilter()
        {
            if (result == null) { view = new List<Finding>(); gridF.RowCount = 0; UpdateCountLabel(); return; }
            int[] minMap = { -1, 4, 3, 2, 1 };
            int minSev = minMap[Math.Max(0, cbSev.SelectedIndex)];
            Rule rule = cbRule.SelectedIndex > 0 ? ruleChoices[cbRule.SelectedIndex - 1] : null;
            bool anyOut = cbOut.SelectedIndex <= 0;
            Outcome oc = anyOut ? Outcome.NA : OutChoices[cbOut.SelectedIndex - 1];
            string ip = tbIp.Text.Trim();
            string q = tbSearch.Text.Trim();

            IEnumerable<Finding> qy = result.Findings;
            if (minSev >= 0) qy = qy.Where(f => (int)f.Rule.Severity >= minSev);
            if (rule != null) qy = qy.Where(f => f.Rule == rule);
            if (!anyOut) qy = qy.Where(f => f.Outcome == oc);
            if (ip.Length > 0) qy = qy.Where(f => MatchIp(f.Ip, ip));
            if (q.Length > 0) qy = qy.Where(f => f.Url.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                || f.Ua.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 || f.Detail.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0);
            view = qy.ToList();
            SortFindings();
            RefreshFindingsGrid();
        }

        void RefreshFindingsGrid()
        {
            gridF.RowCount = 0;
            gridF.RowCount = view.Count;
            gridF.Invalidate();
            if (view.Count > 0) { gridF.ClearSelection(); gridF.Rows[0].Selected = true; gridF.CurrentCell = gridF.Rows[0].Cells[0]; }
            UpdateCountLabel();
            ShowDetail();
        }

        void SortFindings()
        {
            foreach (DataGridViewColumn c in gridF.Columns) c.HeaderCell.SortGlyphDirection = SortOrder.None;
            if (fSortCol < 0) { view.Sort(Scanner.DefaultOrder); return; }
            int col = fSortCol;
            Comparison<Finding> cmp;
            switch (col)
            {
                case 0: cmp = (a, b) => ((int)a.Rule.Severity).CompareTo((int)b.Rule.Severity); break;
                case 1: cmp = (a, b) => ((int)a.Outcome).CompareTo((int)b.Outcome); break;
                case 2: cmp = (a, b) => Nullable.Compare(a.Time, b.Time); break;
                case 6: cmp = (a, b) => a.Status.CompareTo(b.Status); break;
                default: cmp = (a, b) => string.Compare(Convert.ToString(FCell(a, col)), Convert.ToString(FCell(b, col)), StringComparison.OrdinalIgnoreCase); break;
            }
            if (!fSortAsc) { var c0 = cmp; cmp = (a, b) => c0(b, a); }
            view.Sort(cmp);
            gridF.Columns[col].HeaderCell.SortGlyphDirection = fSortAsc ? SortOrder.Ascending : SortOrder.Descending;
        }

        void UpdateCountLabel()
        {
            if (result == null) { lCount.Text = ""; return; }
            lCount.Text = L.T("แสดง " + view.Count.ToString("N0") + " จาก " + result.Findings.Count.ToString("N0") + " รายการ",
                              view.Count.ToString("N0") + " of " + result.Findings.Count.ToString("N0") + " shown")
                + (result.Truncated ? L.T(" (เก็บรายละเอียดสูงสุด " + Scanner.MaxStored.ToString("N0") + ")", " (details capped at " + Scanner.MaxStored.ToString("N0") + ")") : "");
        }

        void Add(string text, Font f, Color c)
        {
            rtDetail.SelectionStart = rtDetail.TextLength;
            rtDetail.SelectionLength = 0;
            rtDetail.SelectionFont = f;
            rtDetail.SelectionColor = c;
            rtDetail.AppendText(text);
        }

        void KV(string k, string v)
        {
            Add(k + ": ", fBold, Color.FromArgb(73, 80, 87));
            Add(v + "\n", fNormal, Color.Black);
        }

        void ShowDetail()
        {
            rtDetail.Clear();
            if (result == null || gridF.CurrentRow == null || gridF.CurrentRow.Index < 0 || gridF.CurrentRow.Index >= view.Count)
            {
                if (result != null) Add(L.T("เลือกแถวด้านบนเพื่อดูคำอธิบาย", "Select a row above to see the explanation"), fNormal, Color.Gray);
                return;
            }
            var f = view[gridF.CurrentRow.Index];
            var r = f.Rule;
            Add(r.Name, fHead, L.SevColor(r.Severity) == L.SevColor(Sev.Info) ? Color.DimGray : (r.Severity >= Sev.High ? L.SevColor(r.Severity) : Color.FromArgb(73, 80, 87)));
            Add("   [" + L.T("ระดับ ", "Severity ") + L.SevName(r.Severity) + "]\n", fBold, Color.DimGray);
            if (r.OutcomeRelevant)
            {
                Add(L.T("ผลลัพธ์", "Outcome") + ": ", fBold, Color.FromArgb(73, 80, 87));
                Add(L.OutName(f.Outcome), fBold, f.Outcome == Outcome.Success ? Color.FromArgb(201, 42, 42) : Color.Black);
                Add(" — " + L.OutExplain(f.Outcome) + "\n", fNormal, Color.Black);
            }
            if (f.Detail.Length > 0) { Add(f.Detail + "\n", fBold, Color.FromArgb(201, 42, 42)); }
            KV(L.T("เวลา", "Time"), (f.Time.HasValue ? f.Time.Value.ToString("yyyy-MM-dd HH:mm:ss") : "-") + L.T("  (IIS = UTC, ไทย +7 ชม.)", "  (IIS = UTC)"));
            KV("IP", f.Ip + "  (" + (Scanner.IsInternal(f.Ip) ? L.T("IP ภายใน", "internal IP") : L.T("IP ภายนอก", "external IP")) + ")");
            if (!f.Behavior)
            {
                KV("Request", f.Method + "  " + L.T("สถานะ ", "status ") + f.Status + (f.Port > 0 ? "  port " + f.Port : "") + (f.TimeTaken >= 0 ? "  time-taken " + f.TimeTaken + " ms" : ""));
                KV(L.T("URL (ถอดรหัสแล้ว)", "URL (decoded)"), f.Url);
                if (f.Ua.Length > 0) KV("User-Agent", f.Ua);
                KV(L.T("ไฟล์", "File"), f.File + " : " + L.T("บรรทัด ", "line ") + f.Line);
            }
            Add("\n" + L.T("คืออะไร", "What is it") + "\n", fBold, Color.FromArgb(25, 113, 194));
            Add(r.Desc + "\n", fNormal, Color.Black);
            Add("\n" + L.T("ผลกระทบถ้าสำเร็จ", "Impact if successful") + "\n", fBold, Color.FromArgb(201, 42, 42));
            Add(r.Impact + "\n", fNormal, Color.Black);
            Add("\n" + L.T("วิธีป้องกัน / แก้ไข", "Prevention / Fix") + "\n", fBold, Color.FromArgb(47, 158, 68));
            Add(r.Fix.Replace(" • ", "\n• ").Insert(0, "• ") + "\n", fNormal, Color.Black);
            if (!f.Behavior)
            {
                Add("\n" + L.T("บรรทัด log ดิบ", "Raw log line") + "\n", fBold, Color.FromArgb(73, 80, 87));
                Add(f.Raw + "\n", fNormal, Color.DimGray);
            }
            rtDetail.SelectionStart = 0;
            rtDetail.ScrollToCaret();
        }

        // ---------- IP grid
        object IpCell(IpStat x, int c)
        {
            switch (c)
            {
                case 0: return x.Ip;
                case 1: return x.Internal ? L.T("ภายใน", "Internal") : L.T("ภายนอก", "External");
                case 2: return x.Total.ToString("N0");
                case 3: return x.AttackLines.ToString("N0");
                case 4: return x.Success.ToString("N0");
                case 5: return x.MaxSev >= 0 ? L.SevName((Sev)x.MaxSev) : "-";
                case 6: return x.RuleNames();
                case 7: return x.First.HasValue ? x.First.Value.ToString("yyyy-MM-dd HH:mm:ss") : "";
                case 8: return x.Last.HasValue ? x.Last.Value.ToString("yyyy-MM-dd HH:mm:ss") : "";
            }
            return "";
        }

        void SortIps()
        {
            foreach (DataGridViewColumn c in gridIp.Columns) c.HeaderCell.SortGlyphDirection = SortOrder.None;
            Comparison<IpStat> cmp;
            if (ipSortCol < 0)
            {
                cmp = (a, b) =>
                {
                    int r = b.Success.CompareTo(a.Success);
                    if (r == 0) r = b.MaxSev.CompareTo(a.MaxSev);
                    if (r == 0) r = b.AttackLines.CompareTo(a.AttackLines);
                    if (r == 0) r = b.Total.CompareTo(a.Total);
                    return r;
                };
                ipView.Sort(cmp);
                return;
            }
            int col = ipSortCol;
            switch (col)
            {
                case 2: cmp = (a, b) => a.Total.CompareTo(b.Total); break;
                case 3: cmp = (a, b) => a.AttackLines.CompareTo(b.AttackLines); break;
                case 4: cmp = (a, b) => a.Success.CompareTo(b.Success); break;
                case 5: cmp = (a, b) => a.MaxSev.CompareTo(b.MaxSev); break;
                case 7: cmp = (a, b) => Nullable.Compare(a.First, b.First); break;
                case 8: cmp = (a, b) => Nullable.Compare(a.Last, b.Last); break;
                default: cmp = (a, b) => string.Compare(Convert.ToString(IpCell(a, col)), Convert.ToString(IpCell(b, col)), StringComparison.OrdinalIgnoreCase); break;
            }
            if (!ipSortAsc) { var c0 = cmp; cmp = (a, b) => c0(b, a); }
            ipView.Sort(cmp);
            gridIp.Columns[col].HeaderCell.SortGlyphDirection = ipSortAsc ? SortOrder.Ascending : SortOrder.Descending;
        }

        // ---------- export
        void ExportHtml()
        {
            if (result == null) return;
            using (var d = new SaveFileDialog())
            {
                d.Filter = "HTML (*.html)|*.html";
                d.FileName = "attack-report-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".html";
                if (d.ShowDialog(this) != DialogResult.OK) return;
                File.WriteAllText(d.FileName, Report.Build(result), new UTF8Encoding(true));
                if (MessageBox.Show(this, L.T("บันทึกแล้ว เปิดรายงานเลยไหม?", "Saved. Open the report now?"), Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    try { Process.Start(d.FileName); } catch { }
                }
            }
        }

        static string Csv(string s)
        {
            s = s ?? "";
            if (s.Length > 0 && "=+-@\t\r".IndexOf(s[0]) >= 0) s = "'" + s; // block CSV formula injection from attacker-controlled text
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }

        void ExportCsv()
        {
            if (result == null) return;
            using (var d = new SaveFileDialog())
            {
                d.Filter = "CSV (*.csv)|*.csv";
                d.FileName = "attack-findings-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".csv";
                if (d.ShowDialog(this) != DialogResult.OK) return;
                using (var w = new StreamWriter(d.FileName, false, new UTF8Encoding(true)))
                {
                    w.WriteLine("Severity,Outcome,Time,IP,IPType,AttackType,Method,Status,URL,Detail,UserAgent,File,Line");
                    foreach (var f in view)
                    {
                        w.WriteLine(string.Join(",", new[] {
                            Csv(L.SevName(f.Rule.Severity)), Csv(L.OutName(f.Outcome)), Csv(f.Time.HasValue ? f.Time.Value.ToString("yyyy-MM-dd HH:mm:ss") : ""),
                            Csv(f.Ip), Csv(Scanner.IsInternal(f.Ip) ? "internal" : "external"), Csv(f.Rule.Name), Csv(f.Method),
                            Csv(f.Status == 0 ? "" : f.Status.ToString()), Csv(f.Url), Csv(f.Detail), Csv(f.Ua), Csv(f.File), Csv(f.Line > 0 ? f.Line.ToString() : "") }));
                    }
                }
                MessageBox.Show(this, L.T("บันทึก " + view.Count.ToString("N0") + " รายการ (ตามตัวกรองปัจจุบัน) แล้ว", "Saved " + view.Count.ToString("N0") + " rows (current filter)."),
                    Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }
    }

    // ------------------------------------------------------------------ entry
    static class Program
    {
        [DllImport("user32.dll")]
        static extern bool SetProcessDPIAware();

        [STAThread]
        static int Main(string[] args)
        {
            // invariant culture: avoid Buddhist-calendar years (th-TH) and locale number formats in output
            Thread.CurrentThread.CurrentCulture = CultureInfo.InvariantCulture;
            CultureInfo.DefaultThreadCurrentCulture = CultureInfo.InvariantCulture;
            if (args.Length > 0 && args[0].Equals("--report", StringComparison.OrdinalIgnoreCase)) return Cli(args);
            try { if (Environment.OSVersion.Version.Major >= 6) SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            var rest = args.ToList();
            int en = rest.FindIndex(x => x.Equals("--en", StringComparison.OrdinalIgnoreCase));
            if (en >= 0) { L.TH = false; rest.RemoveAt(en); }
            int startTab = 0;
            int ti = rest.FindIndex(x => x.Equals("--tab", StringComparison.OrdinalIgnoreCase));
            if (ti >= 0 && ti + 1 < rest.Count) { int.TryParse(rest[ti + 1], out startTab); rest.RemoveRange(ti, 2); }
            var form = new MainForm(rest);
            form.StartTab = startTab;
            Application.Run(form);
            return 0;
        }

        // LogAttackScanner.exe --report [--en] out.html <file-or-folder>...
        static int Cli(string[] args)
        {
            var rest = args.Skip(1).ToList();
            if (rest.Count > 0 && rest[0].Equals("--en", StringComparison.OrdinalIgnoreCase)) { L.TH = false; rest.RemoveAt(0); }
            if (rest.Count < 2) return 2;
            string output = rest[0];
            var files = Scanner.Expand(rest.Skip(1));
            if (files.Count == 0) return 3;
            var r = new Scanner().Run(files);
            File.WriteAllText(output, Report.Build(r), new UTF8Encoding(true));
            long hiSucc = r.Stats.Where(kv => kv.Key.Severity >= Sev.High && kv.Key.OutcomeRelevant).Sum(kv => kv.Value.Success);
            return hiSucc > 0 ? 1 : 0;
        }
    }
}
