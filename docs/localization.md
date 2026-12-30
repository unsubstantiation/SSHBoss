# Localization

SSHBoss ships in English, Spanish, German, French, Japanese, Simplified Chinese, Ukrainian, Korean,
Thai and Hindi. Every interface message in `locales/*.json` is translated in each language. A few words
are spelled the same in a language (protocol names such as Telnet, or cognates such as French `Mode`).
Those stay identical on purpose, and the xtask translation checks keep that set explicit.

**Not translated:** server prompts, protocol data, logs, system error details, file contents, names,
paths, fingerprints and command names.

## Choosing a language

- **Window:** the **Language** selector. Otherwise the first supported browser language, then English.
  Changing it reloads the page; sessions and transfers continue.
- **Script engine:** the first set variable of `SSHBOSS_LANGUAGE`, `LC_ALL`, `LC_MESSAGES` and `LANG`.

## Changing the text

1. Edit `locales/*.json`: `gui` for the window, `cli` for the script engine. Every language must have the
   same keys.
2. Keep placeholders such as `{path}` exactly as they are. You may reorder them.
3. In code, use `t`/`tn` for the interface and the `sshboss-i18n` helpers for the engine. Static text in
   `ui/web/index.html` must come before the page script.
4. Run `cargo xtask update-translations --check` to verify key parity and placeholders, then `npm --prefix ui test`.

The checks find missing keys and broken placeholders. They do not judge the translation, and they do not
find every message built at run time.

**Adding a language:** add `locales/<code>.json` with the same keys, register the code in
`crates/sshboss-i18n/src/lib.rs`, and add its native name to `LANGUAGE_NAMES` in `ui/src/app.ts`. Only
singular and plural forms are supported.

## Conventions

Keep protocol, option and command tokens in Latin script (`ETag`, `MLSD`, `nxproxy`, switch names, enum
values such as `on`/`off`). Localize example values (`user`, `sample`).

**German**

- Capitalize placeholders in help text: `<Datei>`, `DATEI`.
- A saved site is a "Verbindung"; the Site Manager is "Verbindungsverwaltung".
- Failures are noun phrases fitting `{operation} '{path}' nicht möglich.`
- `{what}` includes its article: "Der Befehl".

**French**

- No-break space (U+00A0) before `:`, `;`, `?`, `!` and inside « ». Use ’ for elisions. Keep straight
  quotes around literals such as `'{path}'`.
- Failures are capitalized noun phrases ("Lecture de") fitting `{operation} '{path}' impossible.`
- `{what}` includes its article ("La commande"). Avoid gender agreement where it is used.
- Upload is "envoyer", download is "télécharger", and a saved site is a "site".

**Japanese**

- `Intl.PluralRules` always selects `other`, so both `tn` forms carry the same text (`{count} 件の一致`).
- Full sentences put the object first (`{path} を {editor} で開きました。`). Operation fragments are
  nominalized (`アップロード`, `属性の読取り`).

**Chinese (Simplified)**

- Both `tn` forms carry the same text (`{count} 个匹配`).
- Full sentences put the object before the verb (`已在 {editor} 中打开 {path}。`). Operation fragments are
  verb phrases (`上传到`, `读取属性`).
- Sentence punctuation is fullwidth (`。`, `：`, `，`).

**Ukrainian**

- Three plural categories (`one`/`few`/`many`), but only singular and plural forms are supported. Messages
  with `{count}` avoid case agreement, so both `tn` forms carry the same wording (`{count} записів`).
- Operation fragments are infinitive phrases (`копіювати`, `відправити до`).
- The apostrophe is U+02BC (`ʼ`), as in `обʼєкт`.

**Korean**

- Both `tn` forms are the same (`{count}개 항목`). Counts use the counter form (`항목 {count}개`).
- Operation fragments are verb or noun phrases (`체크섬 계산`, `읽기`) fitting
  `'{path}': {operation}에 실패했습니다. {reason}`.

**Thai**

- Both `tn` forms are the same (`ตรงกัน {count} รายการ`). Counts use the classifier form
  (`เลือกไอเท็ม {count} รายการ`).
- Operation fragments are verb phrases (`อ่าน`, `คำนวณเช็กซัมของ`) fitting `ไม่สามารถ{operation} '{path}' ได้ {reason}`.

**Hindi**

- `Intl.PluralRules` selects `one` for 0 and 1 and `other` otherwise. The singular `tn` form covers 0 and 1
  (`{count} प्रविष्टि`); some nouns read the same in both forms, such as `{count} मेल`.
- Counts use classifier-style nouns (`रिमोट पैनल में {count} आइटम चयनित`). Operation fragments are verb
  phrases (`पढ़ाई`, `चेकसम निकालना`) fitting `'{path}' पर {operation} नहीं हो सका। {reason}`.

**Decimals** use a point in Korean, Thai and Hindi (`1.5 KB`).
