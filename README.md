# Phishing Investigation Automation Script

סקריפט עזר לחקירת פישינג (Tier 1): קולט Header של מייל, מפיק IP מקור, תוצאות SPF/DKIM, מפענח URLs ובודק מול VirusTotal/AbuseIPDB (אם יש מפתחות API). מייצר דוח Markdown קטן.

## התקנה

1) דרישות:
- Python 3.9+

2) התקנת חבילות:

```bash
pip install -r requirements.txt
```

Windows PowerShell:

```powershell
pip install -r requirements.txt
```

## משתני סביבה (אופציונלי)

- VirusTotal: `VT_API_KEY`
- AbuseIPDB: `ABUSEIPDB_API_KEY`

Windows PowerShell לדוגמה:

```powershell
$env:VT_API_KEY="VT_KEY_HERE"
$env:ABUSEIPDB_API_KEY="ABUSEIPDB_KEY_HERE"
```

ניתן גם להעביר את המפתחות כפרמטרים ב־CLI.

## שימוש

הרצת הסקריפט עם קובץ headers:

```bash
python phishing_investigator.py --headers headers.txt --out report.md
```

PowerShell:

```powershell
python .\phishing_investigator.py --headers .\headers.txt --out .\report.md
```

קריאה מה־stdin:

```bash
type headers.txt | python phishing_investigator.py --headers -
```

הוספת גוף המייל (לא חובה; לצורך זיהוי URLs מהגוף):

```bash
python phishing_investigator.py --headers headers.txt --body body.txt
```

העברת מפתחות API ישירות:

```bash
python phishing_investigator.py --headers headers.txt --vt-api-key YOUR_VT --abuseipdb-api-key YOUR_ABUSEIPDB
```

התוצר:
- דוח Markdown עם:
  - Source IP (כולל בדיקות VT/AbuseIPDB אם זמינות)
  - SPF/DKIM מתוצאות `Authentication-Results` / `Received-SPF`
  - זיהוי ו־Decoding של URLs (כולל בדיקת VT אם מפתח סופק)
- תצוגת סיכום קצרה ב־stdout

## הערות
- איתור ה־Source IP מתבצע בהיוריסטיקה פשוטה על בסיס כותרות `Received`.
- אם אין מפתחות API, הסקריפט ימשיך לעבוד ויווצר דוח חלקי.
- מומלץ להריץ על Headers מלאים כפי שמתקבלים מהלקוח/שרת הדואר.


