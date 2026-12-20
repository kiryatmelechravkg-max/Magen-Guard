# Magen Guard – POC, שלב 0 (תשתית בדיקה)

שלב 0 לא מכיל אכיפה, שירות או ממשק. מטרתו אחת: להוכיח שכלי המדידה אמינים לפני שבונים עליהם את שלבי האכיפה.
התוכנית המלאה: `docs/poc-plan.md` (גרסה 1.1).

## מה בפנים

| רכיב | תפקיד |
|---|---|
| `tests/ProbeApp` | מבצעת פעולה אחת (קובץ, רשת, whoami) ומדווחת JSON עם קוד השגיאה האמיתי. חסומה לנתיבים שמחוץ ל-`MG_TEST_ROOTS` |
| `tests/NetServer` | שרת TCP שרושם כל חיבור שהתקבל. משמש מתבונן חיצוני: חיבור שנחסם לא יופיע בלוג |
| `tools/snapshot.ps1` | צילום מצב: ACL (`icacls /save`), פילטרי WFP (`netsh wfp`), פרופילי AppContainer |
| `tools/compare-snapshots.ps1` | השוואה בין שני צילומים. exit 0 זהים, 1 שונים, 2 לא ניתנים להשוואה |
| `tests/Baseline.Tests` | 14 בדיקות שמוכיחות שהמדידה עצמה עובדת |
| `build.ps1` | בנייה, `-Test` להרצת הבדיקות, `-Publish` ל-exe עצמאי (נדרש משלב 1) |

## הרצה (ב-VM של Windows, מומלץ מה-snapshot הנקי)

דרישות: .NET SDK 8 ומעלה (הפרויקטים מוגדרים עם RollForward=LatestMajor, כך שגם מכונה עם runtime 10 בלבד מריצה אותם), PowerShell 5.1 ומעלה. **כדי שבדיקת ה-WFP לא תידלג, פתח את החלון כמנהל.**

```powershell
.\build.ps1 -Test
```

התוצאות ב-`artifacts\test-results\baseline.trx`. בדיקות שתלויות ב-Windows או בהרשאות מנהל מסומנות כ-Skipped ולא כ-Passed כשהתנאי לא מתקיים.

## קריטריוני סיום שלב 0

שלב 0 נחשב גמור רק אם כל התנאים הבאים מתקיימים **ב-VM של Windows**:

1. כל 14 בדיקות ה-baseline עוברות, ללא Skipped, כשהן רצות כמנהל. על Windows 10 וגם על Windows 11.
2. הבדיקה `Wfp_snapshots_taken_back_to_back_are_identical` עוברת. אם היא נכשלת, ה-normalization של ה-XML זקוק לתיקון לפני שלב 1 (ראו להלן).
3. הבדיקה `Acl_compare_detects_a_permission_change_and_reports_identical_after_it_is_reverted` עוברת. אם היא נכשלת, ה-ACL snapshot גס או רועש מדי.
4. `ProbeApp whoami` רץ ומדווח `isAppContainer: false` ו-`integrityRid: 8192` (Medium) מחלון רגיל.

## מה לא אומת

הקוד נכתב בסביבה בלי .NET ובלי Windows, לכן **לא הורץ ולא הודר בכלל**. אין כאן אף תוצאת בדיקה. פריטים שצריכים אימות בהרצה ראשונה:

- **הידור:** ייתכנו שגיאות הידור קטנות ב-ProbeApp, ב-NetServer או בבדיקות.
- **מבנה ה-XML של `netsh wfp show filters`:** `compare-snapshots.ps1` מניח `//filters/item` עם `filterKey`, `displayData/name`, `providerKey`, `layerKey`, `subLayerKey`, `action/type`, `filterCondition`. אם המבנה שונה, ההשוואה תחזיר "IDENTICAL" בטעות כי לא נמצאו פילטרים. **בדוק ידנית** שהקובץ `wfp-filters.xml` מכיל פילטרים ושה-diff אכן מזהה שינוי אחרי הוספת פילטר ידני (`netsh advfirewall firewall add rule ...`).
- **רעש ב-WFP:** פילטרים דינמיים של חומת האש עלולים להשתנות בין צילומים. אם כן, יש להשתמש ב-`-WfpProviderKey` בשלבים הבאים כדי להשוות רק את הפילטרים שלנו.
- **סינטקס `netsh wfp show filters file=...`** ו-`icacls /save` נכתבו מהזיכרון.
- **החזרת ה-ACL לזהה בדיוק** אחרי `icacls /grant` ואז `/remove` (הבדיקה הנ"ל תגלה זאת).
- **תנאי מרוץ מינורי** בבדיקת "פורט סגור": הפורט משוחרר לרגע ועלול להיתפס בידי תהליך אחר.

## בטיחות

- `ProbeApp` מסרב לכל נתיב מחוץ ל-`MG_TEST_ROOTS` (הבדיקה במחרוזת בלבד, כולל נרמול `..`). בלי המשתנה, הוא מסרב לכל פעולת קובץ.
- הבדיקות יוצרות רק תיקיות `mg-test-*` ב-Temp ומוחקות אותן בסוף.
- שלב 0 לא משנה ACL, לא יוצר פילטרי WFP, ולא יוצר פרופילי AppContainer. מבחן ה-ACL משנה הרשאה בתיקיית Temp של הבדיקה בלבד.

## השלב הבא (לא מתחיל אוטומטית)

שלב 1א, AppContainer וקבצים. מתחיל רק אחרי שהתוצאות של שלב 0 הוצגו ונבדקו.

## שלב 1א-0: launcher של AppContainer (חדש, טרם הורץ)

`src/MagenGuard.Enforcement` מכיל פרופיל AppContainer ללא capabilities, הפעלת תהליך בתוכו (`SECURITY_CAPABILITIES` ורשימת handles מוגבלת) ו-`AclGrant` שמוסיף ACE מתיר יחיד ומסיר אותו ב-Dispose.
`tests/AppContainer.Tests` מכיל 5 בדיקות עשן בלבד, לא את המטריצה המלאה:

1. ה-launcher מפעיל תוכנת מערכת ומחזיר קוד יציאה ופלט.
2. התהליך באמת בתוך הקונטיינר: `isAppContainer`, ה-SID המצופה, integrity נמוך (4096), לא מורם.
3. תיקייה ללא ACE חסומה (שגיאה 5), ובדיקת ביקורת מחוץ לקונטיינר מצליחה על אותו קובץ.
4. הרשאת קריאה מאפשרת קריאה וחוסמת כתיבה ויצירה (והקובץ בדיסק לא השתנה). אחר כך הרשאת כתיבה מאפשרת כתיבה.
5. הסרת ה-ACE והפרופיל מחזירה את ה-ACL ואת מצב ה-AppContainer ל-baseline. הבדיקה מוודאת קודם שה-snapshot **כן** מזהה שינוי בזמן ההתקנה, כדי שה-"זהה" בסוף יוכיח משהו.

הרצה: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Test` (מנהל לא נדרש לבדיקות אלה, אבל נדרש לבדיקת ה-WFP של שלב 0).
כשל בבדיקה 1 = בעיה ב-launcher. כשל ב-2 עם פלט ריק = `dotnet.exe` לא עולה בתוך הקונטיינר, וזה ממצא תאימות ולא באג.

## שלב 1א-1: מטריצת קבצים (A1) – חדש, טרם הורץ

`tests/AppContainer.Tests/FileMatrixTests.cs` מריץ 7 פעולות (קריאה, רשימה, יצירה, שינוי, הוספה, מחיקה, שינוי שם) מול 7 פרופילי הרשאה
(`none`, `R`, `W`, `D`, `R+W`, `R+D`, `R+W+D`) בשלושה וריאנטים (קובץ שהיה לפני ה-ACE, קובץ שנוצר אחריו, קובץ בתת-תיקייה), ועוד תאים בתיקיית אח ובתיקיית אב שלא ניתנה להן הרשאה.
כל תא נשפט משני מבטים: מה ש-ProbeApp דיווח (קוד Win32 אמיתי), ומה שנמצא בדיסק אחר כך. התבנית המלאה נכתבת ל-`artifacts\findings\a1-matrix.md`, והבדיקה נכשלת פעם אחת עם רשימת כל אי-ההתאמות.
ציפיות שיוכחו או יופרכו: הרשאה אחת לבדה מאפשרת רק את הפעולות שלה, ושינוי שם דורש גם מחיקה וגם יצירה.
