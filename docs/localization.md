# Localization

SSHBoss ships in English, Spanish, German, French, Japanese, Simplified
Chinese, Ukrainian, Korean, Thai and Hindi. The catalogs in `locales/*.json` are built into the
application, and every interface message
is translated in each shipped language. A handful of words that are spelled
the same in a language — protocol names such as Telnet, or cognates such as
French `Mode` — intentionally stay identical; the xtask translation checks
keep that set explicit and reviewed.

**Not translated:** server prompts, protocol data, logs, system error details,
file contents, names, paths, fingerprints and command names.

## Choosing a language

- **Window:** use the **Language** selector. Otherwise the first supported browser
  language is used, then English. Changing it reloads the page; sessions and
  transfers continue.
- **Script engine:** the first of `SSHBOSS_LANGUAGE`, `LC_ALL`, `LC_MESSAGES` and
  `LANG` that is set.

## Changing the text

1. Edit `locales/*.json`: `gui` for the window, `cli` for the script engine. Every
   language must have the same keys.
2. Keep placeholders such as `{path}` exactly as they are. You can reorder them.
3. In code, use `t` and `tn` for the interface and the `sshboss-i18n` helpers for
   the engine. Static text in `ui/web/index.html` must come before the page
   script.
4. Run `cargo xtask update-translations`. CI runs it with `--check`.
5. Run `npm --prefix ui test`.

The checks find missing keys and broken placeholders. They do not judge the
translation, or find every message built at run time.

To add a language, also register it in `crates/sshboss-i18n/src/lib.rs` and choose
its confirmation letters. Only singular and plural forms are supported.

## Conventions

**German**

- Translate and capitalize placeholders in help text: `<Datei>`, `DATEI`.
- A saved site is a "Verbindung"; the Site Manager is "Verbindungsverwaltung".
- Failed operations are noun phrases that fit
  `{operation} '{path}' nicht möglich.` and
  `{operation} '{path}' ist lokal fehlgeschlagen.`
- `{what}` includes its article: "Der Befehl".

**French**

- Put a no-break space (U+00A0) before `:`, `;`, `?` and `!`, and inside « ».
- Use ’ for elisions. Keep straight quotes around literals such as `'{path}'`.
- Failed operations are capitalized noun phrases ("Lecture de") that fit
  `{operation} '{path}' impossible.` and
  `{operation} '{path}' : échec côté local.`
- `{what}` includes its article ("La commande"). Avoid gender agreement in
  messages that use it.
- Upload is "envoyer", download is "télécharger", and a saved site is a "site".

**Japanese**

- Japanese does not distinguish singular and plural in these messages:
  `Intl.PluralRules` always selects `other`, so both `tn` forms carry the same
  translation (for example `{count} 件の一致`).
- Keep protocol, option and command tokens in Latin script (`ETag`, `MLSD`,
  `nxproxy`, switch names); localize example values (`サンプル`, `ユーザー`).
- Full sentences put the object first (`{path} を {editor} で開きました。`),
  and operation fragments in composed failure messages are nominalized
  (`アップロード`, `属性の読取り`) so the assembled sentence reads correctly.

**Chinese (Simplified)**

- Like Japanese, Chinese does not distinguish singular and plural in these
  messages: both `tn` forms carry the same translation (`{count} 个匹配`).
- Keep protocol, option and command tokens in Latin script (`ETag`, `MLSD`,
  `nxproxy`, switch names, enum values such as `on`/`off`); localize example
  values (`示例`, `用户`).
- Full sentences put the object before the verb
  (`已在 {editor} 中打开 {path}。`), and operation fragments in composed
  failure messages are verb phrases (`上传到`, `读取属性`) so the assembled
  sentence reads correctly.
- Sentence punctuation is fullwidth (`。`, `：`, `，`); quoted literals stay
  as they are.

**Ukrainian**

- Ukrainian has three plural categories in `Intl.PluralRules`
  (`one`/`few`/`many`), but only singular and plural forms are supported, so
  messages with `{count}` avoid case agreement: both `tn` forms carry the
  same wording (for example `{count} записів`).
- Keep protocol, option and command tokens in Latin script (`ETag`, `MLSD`,
  `nxproxy`, switch names, enum values such as `on`/`off`); localize example
  values (`приклад`, `користувач`).
- Operation fragments in composed failure messages are infinitive verb
  phrases (`копіювати`, `відправити до`) so the assembled sentence reads
  correctly.
- The apostrophe is U+02BC (`ʼ`) in words such as `обʼєкт`.

**Korean**

- Like Japanese and Chinese, Korean does not distinguish singular and plural
  in these messages: `Intl.PluralRules` always selects `other`, so both `tn`
  forms carry the same translation (for example `{count}개 항목`).
- Keep protocol, option and command tokens in Latin script (`ETag`, `MLSD`,
  `nxproxy`, switch names, enum values such as `on`/`off`); localize example
  values (`예제`, `사용자`).
- Counts use the counter form (`항목 {count}개`, `일치 {count}개`), operation
  fragments in composed failure messages are verb/noun phrases (`체크섬 계산`,
  `읽기`) that fit `'{path}': {operation}에 실패했습니다. {reason}`, and decimals
  use a point (`1.5 KB`).

**Thai**

- Like Japanese, Chinese and Korean, Thai does not distinguish singular and
  plural in these messages: `Intl.PluralRules` always selects `other`, so
  both `tn` forms carry the same translation (for example
  `ตรงกัน {count} รายการ`).
- Keep protocol, option and command tokens in Latin script (`ETag`, `MLSD`,
  `nxproxy`, switch names, enum values such as `on`/`off`); localize example
  values (`ตัวอย่าง`, `ผู้ใช้`).
- Counts use the classifier form (`เลือกไอเท็ม {count} รายการ`), operation
  fragments in composed failure messages are verb phrases (`อ่าน`,
  `คำนวณเช็กซัมของ`) that fit `ไม่สามารถ{operation} '{path}' ได้ {reason}`, and
  decimals use a point (`1.5 KB`).

**Hindi**

- Hindi groups 0 with the singular: `Intl.PluralRules` selects `one` for
  0 and 1 and `other` otherwise, so the singular `tn` form covers 0 and 1
  (for example `{count} प्रविष्टि` for 0/1 and `{count} प्रविष्टियाँ` for
  larger counts; some nouns read the same in both forms, such as
  `{count} मेल`).
- Keep protocol, option and command tokens in Latin script (`ETag`, `MLSD`,
  `nxproxy`, switch names, enum values such as `on`/`off`); localize example
  values (`उदाहरण`, `उपयोगकर्ता`).
- Counts use classifier-style nouns (`रिमोट पैनल में {count} आइटम चयनित`),
  operation fragments in composed failure messages are verb phrases
  (`पढ़ाई`, `चेकसम निकालना`) that fit `'{path}' पर {operation} नहीं हो सका। {reason}`,
  and decimals use a point (`1.5 KB`).
