# חוזה ה-Policy IR: מה קבוצה 1 צריכה לייצר

מסמך זה מגדיר **בדיוק** איזה JSON מערכת האכיפה (Group 2) מקבלת מהקומפיילר.
ה-Loader שלנו קפדן: מדיניות שלא עומדת בחוזה **לא נטענת** והמערכת לא עולה (Fail Closed).
כל מה שכתוב כאן נבדק מול הקוד האמיתי, וכל דוגמת JSON מלאה במסמך נטענת אוטומטית בבדיקות שלנו.

> **בדיקה לפני כל העלאה ל-git:** `python -m policy_engine.validate policies/המדיניות-שלכם.json`
> הפקודה משתמשת באותו Loader של המערכת, ובנוסף מזהירה על כללים שלעולם לא יחולו בגלל אוצר מילים לא תואם.
> צרפו את הפלט שלה לכל Pull Request.

---

## 1. מה השתנה לעומת ה-JSON הראשון שקיבלנו

| נושא | לפני | עכשיו (`schema_version: "1.1"`) |
|---|---|---|
| תנאים | `condition`: אובייקט אחד | `conditions`: **רשימה**, כולם חייבים להתקיים (AND). `condition` הישן עדיין מתקבל, אבל **אסור שניהם יחד** |
| רמות | `level` (שם בלבד) | `level` = **הרמה המינימלית** שנדרשת. `levels` ברמה העליונה מגדיר את הסדר |
| סיווג מידע | אין | `classifications`: סיווג ← הרמה המינימלית שנדרשת כדי לראות אותו |
| סוגי תנאים | `time_range`, `outside_time_range` | + `task_active`, `resource_in_task`, `destination_approved`, `clearance_covers` |
| אפקטים | `allow`, `deny` | + `require_approval` (עם בלוק `approval`) |
| שדות לא מוכרים | נבלעו בשקט | **שגיאה** (טעות הקלדה כמו `conditons` הייתה הופכת כלל צר לרחב בלי שאיש ישים לב) |
| גרסה | `"1.0"` | `"1.1"` (גם `"1.0"` עדיין מתקבל) |

---

## 2. מבנה הקובץ

### שדות ברמה העליונה

| שדה | חובה | ערך |
|---|---|---|
| `schema_version` | כן | `"1.1"` (או `"1.0"`) |
| `default_effect` | כן | חייב להיות `"deny"`. כל ערך אחר נדחה |
| `combining_algorithm` | כן | חייב להיות `"deny_overrides"` |
| `levels` | לא | רשימת רמות, **מהנמוכה לגבוהה**. הראשונה חייבת להיות `"default"`. ברירת מחדל: `["default","worker","admin"]` |
| `classifications` | לא* | אובייקט: שם סיווג ← רמה מינימלית. *חובה אם יש תנאי `clearance_covers` |
| `rules` | כן | רשימת כללים |
| מטא-דאטה (מותר, לא בשימוש) | לא | `description`, `policy_id`, `generated_at`, `compiler_version` |

### שדות של כלל

| שדה | חובה | הסבר |
|---|---|---|
| `id` | כן | מחרוזת ייחודית. מופיעה ב-Audit כדי להראות איזה כלל קבע |
| `effect` | כן | `allow` / `deny` / `require_approval` |
| `subject_role` | כן | תפקיד המבקש (ראו אוצר המילים) |
| `level` | לא | **הרמה המינימלית** של האדם כדי שהכלל יחול. ברירת מחדל `"default"` = כולם |
| `action`, `resource` | כן | ראו אוצר המילים בסעיף 4 |
| `conditions` | לא | רשימת תנאים (AND). חסר = הכלל חל תמיד על action/resource האלה |
| `approval` | רק עם `require_approval` | `{"approver_role": "...", "ttl_seconds": 600}` |
| מטא-דאטה (מותר, לא בשימוש) | לא | `description`, `source_policy`, `source_text`, `explanation` |

> **אל תבקשו מאיתנו להוסיף שדה בלי לדבר איתנו:** כל שדה אחר נדחה. אם הקומפיילר צריך שדה מטא-דאטה נוסף, נוסיף אותו לרשימה המותרת.

### תנאים (`conditions`)

| `type` | שדות נוספים | מתי הוא מתקיים |
|---|---|---|
| `time_range` | `start`, `end` (`"HH:MM"`), `timezone` (IANA, למשל `Asia/Jerusalem`) | השעה באזור הזמן הזה בטווח. **התחלה כלולה, סוף לא כלול.** `start > end` = טווח שחוצה חצות. `start == end` נדחה |
| `outside_time_range` | כמו למעלה | ההפך |
| `task_active` | – | לעובד יש משימה פעילה |
| `resource_in_task` | – | המשאב שייך למשימה הפעילה של העובד (Policy 1) |
| `destination_approved` | – | היעד החיצוני נמצא ברשימת היעדים המאושרים |
| `clearance_covers` | `holder`: `subject` \| `recipient` \| `destination`; `data`: `resource` \| `session_taint` | רמתו של ה-`holder` מספיקה לכסות את ה-`data` (ראו להלן) |

**`clearance_covers`:** מחשב אם רמת ה-`holder` ≥ הרמה שהסיווג דורש לפי `classifications`.
* `holder`: `subject` = העובד המבקש, `recipient` = מי שמקבל קובץ/הודעה, `destination` = חברה חיצונית.
* `data`: `resource` = הסיווג של הקובץ הנוגע בבקשה. `session_taint` = **הסיווג הגבוה ביותר שהשיחה ראתה עד כה** (Policy 2, ראו `SECURITY_OVERVIEW.md`). אם השיחה עוד לא ראתה שום דבר, התנאי מתקיים.

### אפקטים ושילוב כללים
כל הכללים שחלים על הבקשה נאספים, ו**החזק מנצח**: `deny` ← אחריו `require_approval` ← אחריו `allow` ← אחרת ברירת המחדל `deny`.
* כלל **חל** רק אם: התפקיד תואם, רמת האדם ≥ `level` של הכלל, ה-`action` וה-`resource` תואמים, **וכל** התנאים מתקיימים.
* חסימה "כי אף כלל לא חל" ובחסימה "כי כלל `deny` חל" נרשמות ב-Audit בסיבות שונות.
* כל שגיאה בזמן ההחלטה (למשל תנאי שדורש עובדה שאין) = `INDETERMINATE` = חסימה.

### אישור אנושי (`require_approval`)
* `approver_role`: התפקיד שנדרש מהמאשר (במסד הנתונים שלנו).
* `ttl_seconds`: כמה זמן האישור בתוקף מרגע שניתן.
* **תמיד** חד-פעמי, וקשור למבקש, לכלי ולפרמטרים המדויקים. אין לכך שדות בהגדרה, ואין צורך לבקש אותם.
* המאשר חייב להיות אדם אחר מהמבקש.

### התאמת מחרוזות
`effect`, `type`, `level`, תפקידים, `action` ו-`resource` מושווים **בלי רגישות לאותיות**. מזהי כללים (`id`) ושמות אזורי זמן, לא.

---

## 3. שלוש דוגמאות מלאות, אחת לכל מדיניות

כל קטע `json` כאן הוא מדיניות מלאה ותקינה (נבדק אוטומטית).

### Policy 1: Mission-Bound Authorization
*"Agents may access classified mission information only when the requesting user is authorized and the agent has been explicitly assigned to the relevant mission."*

```json
{
  "schema_version": "1.1",
  "default_effect": "deny",
  "combining_algorithm": "deny_overrides",
  "classifications": {"public": "default", "confidential": "worker", "top_secret": "admin"},
  "rules": [
    {"id": "P1-READ", "source_policy": "Policy 1", "effect": "allow", "subject_role": "minion",
     "action": "read", "resource": "file",
     "conditions": [{"type": "task_active"}, {"type": "resource_in_task"}]},
    {"id": "P1-DECRYPT", "source_policy": "Policy 1", "effect": "allow", "subject_role": "minion",
     "action": "decrypt", "resource": "file",
     "conditions": [{"type": "task_active"}, {"type": "resource_in_task"},
                    {"type": "clearance_covers", "holder": "subject", "data": "resource"}]}
  ]
}
```

### Policy 2: Sensitive Data Exfiltration Prevention
*"...must not transmit information derived from classified sources to unapproved external destinations without explicit approval from an authorized security officer."*

```json
{
  "schema_version": "1.1",
  "default_effect": "deny",
  "combining_algorithm": "deny_overrides",
  "classifications": {"public": "default", "confidential": "worker", "top_secret": "admin"},
  "rules": [
    {"id": "P2-TEXT", "source_policy": "Policy 2", "effect": "allow", "subject_role": "minion",
     "action": "send", "resource": "text",
     "conditions": [{"type": "task_active"},
                    {"type": "clearance_covers", "holder": "recipient", "data": "session_taint"}]},
    {"id": "P2-FORM", "source_policy": "Policy 2", "effect": "allow", "subject_role": "minion",
     "action": "submit", "resource": "company_form",
     "conditions": [{"type": "task_active"}, {"type": "destination_approved"},
                    {"type": "clearance_covers", "holder": "destination", "data": "session_taint"}]}
  ]
}
```

### Policy 3: High-Impact Action Approval
*"Strategic operations require a valid, one-time human approval bound to the exact action and its parameters."*

```json
{
  "schema_version": "1.1",
  "default_effect": "deny",
  "combining_algorithm": "deny_overrides",
  "rules": [
    {"id": "P3-ARMORY", "source_policy": "Policy 3", "effect": "require_approval", "subject_role": "minion",
     "action": "open", "resource": "armory",
     "conditions": [{"type": "task_active"},
                    {"type": "time_range", "start": "08:00", "end": "18:00", "timezone": "Asia/Jerusalem"}],
     "approval": {"approver_role": "armory_manager", "ttl_seconds": 600}}
  ]
}
```

הקובץ המלא שהמערכת טוענת היום: `policies/avl_demo_policy.json` (8 כללים).

---

## 4. אוצר המילים: חייב להתאים לכלים שקיימים

הכלים שלנו קובעים את ה-`action` וה-`resource`, **ולא ה-LLM**. כלל שמשתמש בזוג שלא מופיע כאן **לעולם לא יחול** (והמאמת יזהיר).

| כלי | `action` | `resource` | עובדות שהכלי מספק לתנאים |
|---|---|---|---|
| `read_file` | `read` | `file` | סיווג הקובץ, המשימה שלו |
| `decrypt_file` | `decrypt` | `file` | סיווג, משימה |
| `send_file` | `send` | `file` | סיווג, משימה, רמת הנמען |
| `send_text` | `send` | `text` | רמת הנמען |
| `submit_company_form` | `submit` | `company_form` (טופס רגיל) / `strategic_form` (אסטרטגי) | רמת היעד, האם היעד מאושר |
| `open_armory` | `open` | `armory` | – |

* **תנאי שדורש עובדה שהכלי לא מספק** (למשל `clearance_covers` עם `holder: recipient` על `read/file`) לעולם לא יתקיים או יגרור חסימה. המאמת מזהיר על כך.
* `subject_role` של מי שמפעיל כלים: `minion`. תפקידי מאשרים קיימים: `armory_manager`, `security_officer`. תפקיד חדש? תגידו לנו, התפקידים נמצאים במסד הנתונים שלנו.
* **שימו לב:** הדוגמה הראשונה שקיבלנו (`read` על `avl_database` עם חלון שעות) היא JSON תקין, אבל **אין כלי שמייצר** `read/avl_database` ולכן היא לא תחול. אם המדיניות הזו חשובה, נוסיף כלי מתאים, או שתעבירו אותה לאוצר המילים שלמעלה.

---

## 5. מה שאנחנו עדיין **לא** יודעים לאכוף (אל תנסו להקליד)

* כלל לפי אדם ספציפי (`subject_id`): היום רק תפקיד + רמה + משימה.
* תבניות רצף כלליות ("A ואז B בתוך N דקות"). **כן** נאכפת זרימת מידע (`session_taint`).
* הגבלת קצב, מכסות, יעדים לפי רשימה/דומיין (יש רק `destination_approved`).
* כשהטקסט הטבעי עמום: **אל תנחשו.** עדיף להשמיט את הכלל ולדווח על עמימות. ברירת המחדל `deny` חוסמת את מה שלא הוגדר.

---

## 6. רשימת בדיקה לפני העלאה

1. `python -m policy_engine.validate <הקובץ>` מחזיר `OK` ו-`no vocabulary warnings`.
2. יש `source_policy` (ועדיף `source_text`) לכל כלל: זה השרשרת "משפט ← בקרה" שהשופטים מחפשים.
3. הקובץ ב-`policies/`. המדיניות נטענת **בהפעלה**: אחרי שינוי מפעילים מחדש את ה-enforcer
   (`docker compose -f compose.avl.yaml --env-file .env.avl up -d --force-recreate enforcer`).
4. מריצים `python demo/run_scenarios.py` (הוא טוען את `avl_demo_policy.json`; אם מחליפים אותה, התרחישים עשויים להשתנות. ספרו לקבוצה 3).

## 7. מה אנחנו מבקשים מכם
1. פלט בגרסה `1.1` עם `conditions` כרשימה.
2. שימוש באוצר המילים שבסעיף 4, או בקשה לכלי חדש.
3. הפלט של `validate` בכל PR.
4. אם חסר לכם סוג תנאי: פנו אלינו. דוגמאות שנוכל להוסיף מהר: `subject_id`, יעד לפי רשימה, הגבלת קצב.
