# MITRE ATT&CK to ALSO Microsoft Security Policy Template Mapper

Map **existing ALSO Security templates** to attack scenarios. Each scenario explains its policies.


**Live site:** [Open the mapper](https://coc-ms.github.io/CoC-MS-ALSO-Microsoft-Security-AttackPrevention/)

## Local multilingual review

Run `npm run build`, then `npm run preview`. Open `http://127.0.0.1:5182/`
(English), `/de/` (German), `/fr/` (French), `/es/` (Spanish),
`/ru/` (Russian), `/it/` (Italian), or `/pl/` (Polish). Set `PORT`
to use a different local port. Nothing is published by either command.

The upper-right language selector preserves the selected scenario. Localized
pages are real directories, so direct loads and reloads also work under the
GitHub Pages repository base path; English remains at the existing base URL.
`ui-translations.mjs` contains page and control copy; `content-translations.mjs`
contains scenario and policy explanations. Translation coverage is checked by
`npm test`. Policy IDs, product names, downloadable configuration files and
repository template names remain unchanged. External GitHub package/import
documentation remains in English. GitHub sign-in is not locale-modified.
Terminology follows reviewed localized Microsoft Learn wording where available.
The user-requested term `phishing` is retained in every language.
Russian uses `Условный доступ` and `скрипты`.
Documentation review does not constitute verification against an authenticated
tenant's current UI.

All languages link to the original English Quick Tips PDF at the relevant
scenario page number. Localized link labels explicitly identify it as English.
The original layout, screenshots and content remain unchanged; translated PDF
editions and their generation tooling have been removed.

Source: the supplied `ALSO_Microsoft_Security_Attack_Prevention_Quick_Tips.pdf`,
identical to the repository's English original (SHA-256
`ce5434d01cabd0be895e47c1d2cdb3eec28eec1fbd0c7b2f30d029314fc3b89c`).

**Additional prevention documentation:** [ALSO Microsoft Security Attack Prevention Quick Tips (PDF)](assets/ALSO_Microsoft_Security_Attack_Prevention_Quick_Tips.pdf). Each scenario on the site links to its relevant advisory page.
   
