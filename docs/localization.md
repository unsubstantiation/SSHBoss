# Localization

SSHBoss ships in English, Spanish, German, French, Japanese, Simplified Chinese,
Ukrainian, Korean, Thai and Hindi. The catalogs in `locales/*.json` are built
into the application and every interface message is translated in each shipped
language. A handful of words spelled the same in a language — protocol names
such as Telnet, or cognates such as French `Mode` — intentionally stay
identical; the xtask translation checks keep that set explicit and reviewed.

**Not translated:** server prompts, protocol data, logs, system error details,
file contents, names, paths, fingerprints and command names.

## Choosing a language

- **Window:** the **Language** selector, otherwise the first supported browser
  language, then English. Changing it reloads the page; sessions and transfers
  continue.
- **Script engine:** the first of `SSHBOSS_LANGUAGE`, `LC_ALL`, `LC_MESSAGES`
  and `LANG` that is set.

## Changing the text

1. Edit `locales/*.json`: `gui` for the window, `cli` for the script engine.
   Every language must have the same keys.
2. Keep placeholders such as `{path}` exactly as they are; you can reorder them.
3. In code, use `t`/`tn` for the interface and the `sshboss-i18n` helpers for
   the engine. Static text in `ui/web/index.html` must come before the page
   script.
4. Run `cargo xtask update-translations` (CI runs it with `--check`), then
   `npm --prefix ui test`.

The checks find missing keys and broken placeholders. They do not judge the
translation, or find every message built at run time.

To add a language: add `locales/<code>.json` with the same keys, register the
code in `crates/sshboss-i18n/src/lib.rs`, and add its native display name to
`LANGUAGE_NAMES` in `ui/src/app.ts`. Only singular and plural forms are
supported.

## Conventions

In every language, keep protocol, option and command tokens in Latin script
(`ETag`, `MLSD`, `nxproxy`, switch names, enum values such as `on`/`off`) and
localize example values (`user`, `sample`). The notes below are the exceptions
and the grammar each catalog needs.

**German**

- Translate and capitalize placeholders in help text: `<Datei>`, `DATEI`.
- A saved site is a "Verbindung"; the Site Manager is "Verbindungsverwaltung".
- Failed operations are noun phrases fitting `{operation} '{path}' nicht
  möglich.` and `{operation} '{path}' ist lokal fehlgeschlagen.`
- `{what}` includes its article: "Der Befehl".

**French**

- No-break space (U+00A0) before `:`, `;`, `?` and `!`, and inside « ».
  Use ’ for elisions; keep straight quotes around literals such as `'{path}'`.
- Failed operations are capitalized noun phrases ("Lecture de") fitting
  `{operation} '{path}' impossible.` and `{operation} '{path}' : échec côté
  local.`
- `{what}` includes its article ("La commande"); avoid gender agreement in
  messages that use it.
- Upload is "envoyer", download is "télécharger", a saved site is a "site".

**Japanese**

- `Intl.PluralRules` always selects `other`: both `tn` forms carry the same
  translation (for example `{count} 件の一致`).
- Full sentences put the object first (`{path} を {editor} で開きました。`);
  operation fragments in composed failures are nominalized (`アップロード`,
  `属性の読取り`) so the assembled sentence reads correctly.

**Chinese (Simplified)**

- Like Japanese, both `tn` forms carry the same translation (`{count} 个匹配`).
- Full sentences put the object before the verb (`已在 {editor} 中打开
  {path}。`); operation fragments are verb phrases (`上传到`, `读取属性`).
- Sentence punctuation is fullwidth (`。`, `：`, `，`); quoted literals stay
  as they are.

**Ukrainian**

- Three plural categories (`one`/`few`/`many`) but only singular/plural forms
  are supported, so messages with `{count}` avoid case agreement: both `tn`
  forms carry the same wording (for example `{count} записів`).
- Operation fragments are infinitive verb phrases (`копіювати`,
  `відправити до`) so the assembled sentence reads correctly.
- The apostrophe is U+02BC (`ʼ`), as in `обʼєкт`.

**Korean**

- Like Japanese and Chinese, both `tn` forms are the same (`{count}개 항목`).
- Counts use the counter form (`항목 {count}개`); operation fragments are
  verb/noun phrases (`체크섬 계산`, `읽기`) fitting `'{path}': {operation}에
  실패했습니다. {reason}`; decimals use a point (`1.5 KB`).

**Thai**

- Like Japanese, Chinese and Korean, both `tn` forms are the same (`ตรงกัน
  {count} รายการ`).
- Counts use the classifier form (`เลือกไอเท็ม {count} รายการ`); operation
  fragments are verb phrases (`อ่าน`, `คำนวณเช็กซัมของ`) fitting
  `ไม่สามารถ{operation} '{path}' ได้ {reason}`; decimals use a point (`1.5 KB`).

**Hindi**

- `Intl.PluralRules` selects `one` for 0 and 1, `other` otherwise: the singular
  `tn` form covers 0/1 (for example `{count} प्रविष्टि` for 0/1, `{count}
  प्रविष्टियाँ` above; some nouns read the same in both forms, such as
  `{count} मेल`).
- Counts use classifier-style nouns (`रिमोट पैनल में {count} आइटम चयनित`);
  operation fragments are verb phrases (`पढ़ाई`, `चेकसम निकालना`) fitting
  `'{path}' पर {operation} नहीं हो सका। {reason}`; decimals use a point
  (`1.5 KB`).
