<p align="center">
  <img src="assets/icon.svg" width="128" height="128" alt="starfault">
</p>

<h1 align="center">starfault</h1>

<p align="center">English | <a href="README.zh-TW.md">繁體中文</a></p>

<p align="center">
  <a href="https://github.com/xjin9612/starfault/actions/workflows/ci.yml"><img src="https://github.com/xjin9612/starfault/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

starfault is a daily CVE dashboard. It tracks exploited vulnerabilities (CISA KEV), rising EPSS scores and critical CVEs, and the Telegram bot "the Geologist" sends the alerts. It belongs to the same family as starstrata and starcore and shares their layout, components and bot.

**Website: <https://xjin9612.github.io/starfault/>** (in Traditional Chinese)

- **KEV alerts**: CVEs added to CISA KEV are sent one message each, with the due date and whether forensics are required. You can limit them to CVEs that match your stack.
- **Daily digest**: new CVEs whose EPSS crossed the threshold for the first time, new CVEs with CVSS ≥ 9 that have no EPSS score yet, and CVEs that reach CVSS ≥ 9 seven or more days after publication.
- **Your stack**: new vulnerabilities in products on your private list go to the top of the daily digest. The list lives only in a GitHub secret, never on the site, in logs or in the repository.
- **Website**: Today, watched CVEs, the KEV catalog, CVE detail pages and About the data. The interface is in Traditional Chinese or English, and CVE titles and descriptions can be translated.
- **My stack on the site**: visitors list the products they use to highlight matching CVEs, or to show only those. The list stays in the browser and is never sent.
- Runs entirely on GitHub Actions with state stored as JSON in the repository; no server or database.

![Today page](docs/screenshots/en/today.png)

![CVE detail page](docs/screenshots/en/detail.png)

## Before you start

- **Cost**: public repositories use GitHub's standard runners for free ([GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)).
- **Coverage**: the site only lists CVEs that match an alert rule (KEV, rising EPSS, critical). Look up other CVEs on [CVE.org](https://www.cve.org) or [NVD](https://nvd.nist.gov).
- **Alert timing**: GitHub Actions delays scheduled runs under load and drops some of them ([GitHub Docs](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)). KEV alerts often arrive a few hours late; see [Troubleshooting](#troubleshooting-and-known-limitations) to get them on time.
- **Thresholds are adjustable**: the defaults are EPSS 10% and CVSS 9.0. After a week of real data, tune them with the "Threshold calibration" table on the About the data page (open it from the update time in the header).
- **The Telegram group must be private**: the "Your stack" section of the daily digest reveals your stack. Do not give the group a public username, and keep the invite link private.
- **Gemini free tier**: Google uses content sent to its free services to improve its products, and human reviewers may read it ([Gemini API terms](https://aistudio.google.com/docs/terms)). starfault only sends the public titles and descriptions of CVEs listed on the site, never the stack list.

## Deploy your own

1. Fork this repository and keep it public. When the Actions tab asks whether to enable workflows, enable them.
2. Edit `config.toml`:
   - Set `site.url` to `https://<your-account>.github.io/<repo>/`. With `""`, Telegram messages have no site buttons, and the share preview tags have no URL or image.
   - Set `site.locale` to `zh-TW` or `en` for the site and Telegram messages.
   - Set `translation.target` to the language for CVE titles and descriptions (for example `ja`); `""` turns translation off.
   - `starstrata.url` and `starcore.url` are the family links in the footer; set them to `""` if you don't want them.
3. Delete every file under `state/` if there are any: they are the original author's state. The first run recreates the directory.
4. Under Settings → Secrets and variables → Actions, create these secrets:

   | Name | Required | Purpose |
   |---|---|---|
   | `TELEGRAM_BOT_TOKEN` | No | Telegram bot token; without it no messages are sent |
   | `TELEGRAM_CHAT_ID` | No | The group that receives messages; see [Telegram](#telegram) |
   | `STARFAULT_WATCHLIST` | No | Your stack list (TOML); see [Your stack](#your-stack) |
   | `GEMINI_API_KEY` | No | Translation (default provider), free from [Google AI Studio](https://aistudio.google.com). Without it the original text is shown |
   | `ANTHROPIC_API_KEY` | No | Uses Claude when `translation.provider` is `anthropic` |

   To post into a topic of a group, also create the repository variable `TELEGRAM_THREAD_ID` on the Variables tab of the same page.

5. Under Settings → Pages → Build and deployment, set Source to **GitHub Actions**.
6. First run:
   1. Actions → `Hourly` → Run workflow. The first run only records the KEV snapshot and sends no alerts.
   2. Actions → `Daily` → Run workflow with `backfill_days` set to `30`. This reads the last 30 days of CVEs, so the chart on Today has data. Backfilled CVEs do not trigger EPSS alerts.

   Or with `gh`:

   ```sh
   gh workflow run hourly.yml -R <owner>/<repo>
   gh workflow run daily.yml -R <owner>/<repo> -f backfill_days=30
   ```

After that, `Hourly` runs at minutes 23 and 53 of every hour, and `Daily` runs every day at 22:17 UTC (06:17 in `Asia/Taipei`) with a backup run at 03:47 UTC. Each run updates `state/` and deploys the site; alerts are sent only when there is something to send and Telegram is set up. CVE details for KEV entries are filled in over about 18 `Hourly` runs.

Pushing to `main` does not deploy the site. To publish changes under `web/` right away without updating data:

```sh
gh workflow run daily.yml -R <owner>/<repo> -f site_only=true
```

## Telegram

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy the token. You can use `assets/bot-avatar.png` ("the Geologist", shared by the three projects) as the bot picture.
2. Create a private group, add the bot, and send `/start@<bot username>` in the group. Bots have privacy mode on by default and only receive commands addressed to them in groups ([privacy mode](https://core.telegram.org/bots/features#privacy-mode)).
3. Find the chat ID: in the response, look for a message whose `chat.type` is `group` or `supergroup` and use its `chat.id`.

   ```sh
   curl -s "https://api.telegram.org/bot<token>/getUpdates"
   ```

4. Save `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` as secrets.

To post into a topic of a group with Topics enabled:

1. Enable Topics in the group settings. A group with topics is a supergroup; when a basic group is upgraded it gets a new chat ID ([`migrate_to_chat_id`](https://core.telegram.org/bots/api#message)), so update `TELEGRAM_CHAT_ID`.
2. Send `/start@<bot username>` in the target topic.
3. In the `getUpdates` response above, that message's `message.message_thread_id` is the topic ID. Save it as the repository variable `TELEGRAM_THREAD_ID`.

Without `TELEGRAM_THREAD_ID`, messages go to General ([Telegram forums](https://core.telegram.org/api/forum)). If the value is not a positive integer, nothing is sent and the workflow fails.

| Message | When | Sound |
|---|---|---|
| Added to KEV | Checked regularly, one message per CVE, with "Details" and "CISA KEV" buttons. With `subscribe`, only CVEs that match your stack | Yes |
| Daily digest | Once a day; not sent when empty | Only when it has a "Your stack" section, or matching EPSS crossings with `subscribe` |
| Failure notice | A workflow failed or timed out, with a link to the run | Yes |

## Your stack

Write the products you care about as TOML and save it as the secret `STARFAULT_WATCHLIST`. See [`watchlist.example.toml`](watchlist.example.toml) for the format:

```toml
[[product]]
name = "Example Proxy"                 # name shown in alerts
match = ["example proxy", "exproxy"]   # ways the product name is written, at least one
vendors = ["example labs"]             # optional: limit to these vendors, to rule out same-name products
note = "front proxy"                   # optional: shown in alerts
```

- **How matching works**: case and punctuation do not matter, but terms must match whole words, so `quill` does not match `quillstore`. Only products are matched, not versions; alerts include the affected and fixed versions so you can judge.
- **What to list**: put every spelling of a product in `match`, and every vendor name in `vendors`, including renames, acquisitions and distributions that repackage the product. List libraries inside your applications separately; starfault does not scan dependencies.
- **When a CVE is listed**: new CVEs that match and have CVSS ≥ `watchlist.cvss` (7.0 by default) or no score yet go to the top of the daily digest. They are listed again if the score reaches the threshold later, or if the record later adds a product you use. When a matching CVE is added to KEV, the alert gets an extra "Matches your stack" line.
- **Privacy**: the list and its matches never appear on the site, in state files, in Actions logs or in commits. The Actions page shows how long each step took, which can hint at whether a run had a match, but not at which product matched.
- **Subscribe mode** (`watchlist.subscribe = true`, on in this repository's `config.toml`): Telegram only sends what matches your list, and the daily digest just counts the other alert rules. With `false`, or without a list, everything is sent.
- **Failed messages are not resent** in subscribe mode, or when a daily digest contains only the "Your stack" section. The workflow still succeeds, because a failure or a resend would show in public that something matched.

The full rules are in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#技術棧特別關注) (Traditional Chinese).

## Configuration

All settings live in `config.toml`, and every key has a comment. Unknown keys or out-of-range values stop the run with exit code `2`.

| Section | Controls |
|---|---|
| `[thresholds]` | EPSS and CVSS thresholds, how recent a CVE must be for the EPSS rule, the provisional period |
| `[translation]` | Target language, model provider, model, batch size, per-run limit and request interval |
| `[watchlist]` | The CVSS threshold for stack matches in the digest; `subscribe` |
| `[site]` | Language of the site and messages, time zone, site URL |
| `[starstrata]`, `[starcore]` | URLs for the family links in the footer; `""` leaves a site out |

Changing a threshold does not repeat EPSS alerts. After lowering the EPSS threshold, CVEs already listed stay for their full retention period; after raising it, only CVEs recorded as reaching the new threshold count as rising.

Run times are the `cron` entries in `.github/workflows/hourly.yml` and `daily.yml`.

## Exit codes

Every `starfault` command, as run by the workflows, exits with one of these codes. To run the commands locally, see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) (Traditional Chinese).

| Exit code | Meaning |
|---|---|
| `0` | Success |
| `1` | A data source or Telegram failed; data already fetched is still saved |
| `2` | Invalid configuration, invalid stack list, invalid `TELEGRAM_THREAD_ID` or `--backfill-days` outside 1 to 90; nothing was done |
| `130` | The run was interrupted: the step timed out or the workflow was cancelled |

## Troubleshooting and known limitations

- **Alerts arrive late**: to get them on time, have an external cron service trigger `Hourly` and `Daily` through [`workflow_dispatch`](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event), and keep the GitHub schedule as the backup; nothing is sent twice. For `Hourly`, once an hour after minute 45 is enough.
- **Cannot save My stack**: copy the list before leaving the page, then check browser storage permissions and available space.
- **Stale-source notice on Today**: a source read failed, CVE or KEV data has not been updated for more than 12 hours, or the EPSS data is more than 2 days old. When a workflow fails, a Telegram group that is set up receives a failure notice.
- **CVE titles stay in English**: text without a translation is shown as is and retried every day, at most `translation.max_per_run` texts per run.
- **A detail page says "not found"**: the site only lists CVEs that match an alert rule; watched CVEs are kept for 90 days after their last event.
- **Missed stack matches**: a product written in a way your list does not cover is not matched. After going live, check the list against recent CVEs and add the missing spellings to `match`.
- **Duplicate alerts**: when Telegram does not confirm a message, the next run sends the whole message again, so the same alert can arrive twice. [Messages that are not resent](#your-stack) are the exception.

## Data licensing and credits

- CVE records come from the [CVE Program](https://www.cve.org) ([terms of use](https://www.cve.org/Legal/TermsOfUse)) via [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5), including content from CNAs and CISA ADP (Vulnrichment).
- KEV comes from CISA's [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). KEV due dates are remediation deadlines for US federal agencies; here they are only a reference for urgency.
- EPSS scores come from [FIRST](https://www.first.org/epss/) (Exploit Prediction Scoring System), credited as FIRST requests.

## Development

Design, data formats, rules and tests are in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) (Traditional Chinese).

## License

[MIT](LICENSE)
