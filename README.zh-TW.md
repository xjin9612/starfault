<p align="center">
  <img src="assets/icon.svg" width="128" height="128" alt="starfault">
</p>

<h1 align="center">starfault</h1>

<p align="center"><a href="README.md">English</a> | 繁體中文</p>

<p align="center">
  <a href="https://github.com/xjin9612/starfault/actions/workflows/ci.yml"><img src="https://github.com/xjin9612/starfault/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

starfault 是每日 CVE 儀表板：追蹤已遭利用（CISA KEV）、EPSS 升溫與 Critical 漏洞，並由 Telegram bot「地質學家」推播。它和 starstrata、starcore 屬於同一個家族，共用版面、元件與 bot。

**網站：<https://xjin9612.github.io/starfault/>**

- **KEV 新增推播**：CISA KEV 新增的 CVE 一則一則推播，附期限、是否需鑑識。可以只推播命中技術棧清單的。
- **每日摘要**：EPSS 首次跨過門檻的新 CVE、CVSS ≥ 9 且還沒有 EPSS 分數的新 CVE，以及發布 7 天以上才達到 CVSS ≥ 9 的 CVE。
- **技術棧特別關注**：私人清單裡的產品出現新漏洞時，列在每日摘要最上面。清單只存在 GitHub secret，不出現在網站、log 或 repo。
- **網站**：今日頁、關注 CVE、KEV 目錄、CVE 詳細頁與「關於資料」頁。介面可選繁體中文或英文，CVE 標題與描述可以翻譯。
- **網站上的「我的技術棧」**：訪客列出自己用的產品，命中的 CVE 會標出來，也可以只看命中的項目。清單只存在該瀏覽器，不會送出。
- 全部在 GitHub Actions 上執行，狀態存成 repo 裡的 JSON，不需要伺服器或資料庫。

![今日頁](docs/screenshots/zh-TW/today.png)

![CVE 詳細頁](docs/screenshots/zh-TW/detail.png)

## 開始前須知

- **費用**：公開 repo 使用 GitHub 提供的標準 runner 免費（[GitHub Actions 計費](https://docs.github.com/en/billing/concepts/product-billing/github-actions)）。
- **收錄範圍**：網站只收錄符合推播規則的 CVE（KEV、EPSS 升溫、Critical）。其他 CVE 請到 [CVE.org](https://www.cve.org) 或 [NVD](https://nvd.nist.gov) 查詢。
- **推播時間**：GitHub Actions 的排程在負載高時會延後，也會丟棄部分執行（[GitHub 文件](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)）。KEV 推播常晚數小時，要準時收到見[疑難排解](#疑難排解與已知限制)。
- **門檻可以調整**：預設是 EPSS 10%、CVSS 9.0。上線一週後，可以依「關於資料」頁的「門檻校準」表調整（從頁首的更新時間進入）。
- **Telegram 群組必須是私人群組**：每日摘要的「你的技術棧」段落會透露你的技術棧。不要設公開帳號，邀請連結不要外流。
- **Gemini 免費方案**：Google 會用免費服務收到的內容改進產品，也可能經人工審閱（[Gemini API 條款](https://aistudio.google.com/docs/terms)）。starfault 只送出網站收錄的公開 CVE 標題與描述，不送出技術棧清單。

## 部署自己的版本

1. fork 這個 repo，保持公開。Actions 頁面要求啟用 workflow 時，選擇啟用。
2. 編輯 `config.toml`：
   - `site.url` 改成 `https://<你的帳號>.github.io/<repo>/`。設為 `""` 時，Telegram 不附網站按鈕，分享預覽標籤也不帶網址與圖片。
   - `site.locale` 設為 `zh-TW` 或 `en`，決定網站與 Telegram 訊息的語言。
   - `translation.target` 設成 CVE 標題與描述要翻成的語言（例如 `ja`）；設為 `""` 則不翻譯。
   - `starstrata.url`、`starcore.url` 是頁尾家族導覽的連結；不需要時設為 `""`。
3. `state/` 底下有檔案時全部刪除：那是原作者的狀態。第一次執行會重新建立這個目錄。
4. 在 Settings → Secrets and variables → Actions 建立 secrets：

   | 名稱 | 必要 | 用途 |
   |---|---|---|
   | `TELEGRAM_BOT_TOKEN` | 否 | Telegram bot token；未設定時不發送訊息 |
   | `TELEGRAM_CHAT_ID` | 否 | 接收訊息的群組；見 [Telegram](#telegram) |
   | `STARFAULT_WATCHLIST` | 否 | 技術棧清單（TOML）；見 [技術棧特別關注](#技術棧特別關注) |
   | `GEMINI_API_KEY` | 否 | 翻譯（預設供應商），在 [Google AI Studio](https://aistudio.google.com) 免費建立。未設定時顯示原文 |
   | `ANTHROPIC_API_KEY` | 否 | `translation.provider` 設為 `anthropic` 時改用 Claude |

   要發到群組的某個主題時，另外在同一頁的 Variables 分頁建立 repository variable `TELEGRAM_THREAD_ID`。

5. 在 Settings → Pages → Build and deployment，把 Source 設為 **GitHub Actions**。
6. 第一次執行：
   1. Actions → `Hourly` → Run workflow。第一次只建立 KEV 快照，不推播。
   2. Actions → `Daily` → Run workflow，`backfill_days` 填 `30`：讀取近 30 天的 CVE，今日頁的圖表就有資料。補讀的 CVE 不推播 EPSS。

   也可以用 `gh`：

   ```sh
   gh workflow run hourly.yml -R <owner>/<repo>
   gh workflow run daily.yml -R <owner>/<repo> -f backfill_days=30
   ```

之後 `Hourly` 在每小時第 23 分與第 53 分執行，`Daily` 每天 UTC 22:17（`Asia/Taipei` 06:17）執行，UTC 03:47 有一次備援。每次執行會更新 `state/` 並部署網站；有待發內容且設定了 Telegram 時才推播。KEV 的 CVE 詳細資料分批補齊，大約需要 18 次 `Hourly`。

push 到 `main` 不會部署網站。想立刻上線 `web/` 的改動、不更新資料時：

```sh
gh workflow run daily.yml -R <owner>/<repo> -f site_only=true
```

## Telegram

1. 用 [@BotFather](https://t.me/BotFather) 建立 bot，複製 token。bot 頭像可以用 `assets/bot-avatar.png`（「地質學家」，三個專案共用）。
2. 建立私人群組，把 bot 加進去，在群組裡傳 `/start@<bot 帳號>`。bot 預設開啟 privacy mode，在群組裡只收得到指名給它的指令（[privacy mode](https://core.telegram.org/bots/features#privacy-mode)）。
3. 查出 chat ID：在回應中找 `chat.type` 為 `group` 或 `supergroup` 的訊息，使用它的 `chat.id`。

   ```sh
   curl -s "https://api.telegram.org/bot<token>/getUpdates"
   ```

4. 把 `TELEGRAM_BOT_TOKEN` 與 `TELEGRAM_CHAT_ID` 存成 secrets。

要把訊息發到開啟 Topics 的群組裡的某個主題：

1. 在群組設定開啟 Topics。有主題的群組是超級群組，一般群組升級後會換成新的 chat ID（[`migrate_to_chat_id`](https://core.telegram.org/bots/api#message)），要更新 `TELEGRAM_CHAT_ID`。
2. 在目標主題裡傳 `/start@<bot 帳號>`。
3. 在上面 `getUpdates` 的回應中，這則訊息的 `message.message_thread_id` 就是主題 ID，存成 repository variable `TELEGRAM_THREAD_ID`。

沒有設定 `TELEGRAM_THREAD_ID` 時，訊息發到 General（[Telegram 論壇說明](https://core.telegram.org/api/forum)）。值不是正整數時不發送任何訊息，workflow 標為失敗。

| 訊息 | 時機 | 通知音 |
|---|---|---|
| KEV 新增 | 定期檢查，一則一個 CVE，附「詳細頁」「CISA KEV」按鈕。訂閱模式只發命中技術棧的 | 有 |
| 每日摘要 | 每天一次；沒有內容時不發 | 有「你的技術棧」段落，或訂閱模式下有命中的 EPSS 跨過時有，否則靜音 |
| 失敗通知 | workflow 失敗或逾時，附執行連結 | 有 |

## 技術棧特別關注

把你在意的產品寫成 TOML，存成 secret `STARFAULT_WATCHLIST`。格式見 [`watchlist.example.toml`](watchlist.example.toml)：

```toml
[[product]]
name = "Example Proxy"                 # 推播顯示的名稱
match = ["example proxy", "exproxy"]   # 產品名稱的各種寫法，至少一個
vendors = ["example labs"]             # 選填：限定廠商，排除同名產品
note = "前端代理"                       # 選填：顯示在推播
```

- **怎麼比對**：大小寫與標點不影響比對，但要以完整詞出現，`quill` 不會命中 `quillstore`。只比對產品，不看版本；推播附上受影響版本與修補版本，由你判斷。
- **清單怎麼寫**：同一個產品的不同寫法都列在 `match`。改名、被收購或由發行版重新包裝的廠商，都列在 `vendors`。應用程式內含的函式庫要另外列，starfault 不掃描相依套件。
- **什麼時候列出**：命中且 CVSS ≥ `watchlist.cvss`（預設 7.0）或還沒有分數的新 CVE，列在每日摘要最上面。之後分數才達到門檻，或 CVE 紀錄補上你用的產品時，會再列一次。列入 KEV 時，即時推播多一行「命中你的技術棧」。
- **隱私**：清單與命中結果不會出現在網站、狀態檔、Actions log 或 commit。Actions 頁面公開每個步驟的耗時，可以推測當次有沒有命中，看不出命中哪一項產品。
- **訂閱模式**（`watchlist.subscribe = true`，本 repo 的 `config.toml` 已開啟）：Telegram 只發命中清單的項目，其他公開規則在每日摘要只列筆數。設為 `false` 或沒有清單時全部發送。
- **發送失敗不補發**：訂閱模式的訊息，以及只有「你的技術棧」段落的每日摘要，發送失敗後不再補發，workflow 照樣成功。失敗或補發都會公開透露有命中。

完整規則見 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#技術棧特別關注)。

## 設定

所有設定都在 `config.toml`，每個鍵都有註解。未知的鍵或超出範圍的值會讓執行停止，結束碼 `2`。

| 區段 | 控制 |
|---|---|
| `[thresholds]` | EPSS 與 CVSS 門檻、EPSS 規則看發布幾天內的 CVE、門檻暫定期限 |
| `[translation]` | 翻譯的目標語言、模型供應商、模型、每批則數、每次上限與請求間隔 |
| `[watchlist]` | 技術棧命中時列入摘要的 CVSS 門檻；`subscribe` 訂閱模式 |
| `[site]` | 網站與訊息的語言、時區、網站網址 |
| `[starstrata]`、`[starcore]` | 頁尾家族導覽連到的網址；`""` 表示不列出 |

調整門檻不會重發 EPSS 通知。調低 EPSS 門檻後，已收錄的 CVE 保留至原期限；調高後，只有達到新門檻紀錄的 CVE 才算 EPSS 升溫。

執行時間寫在 `.github/workflows/hourly.yml` 與 `daily.yml` 的 `cron`。

## 結束碼

workflow 執行的每個 `starfault` 指令都以下列結束碼結束。要在本機執行指令，見 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。

| 結束碼 | 意義 |
|---|---|
| `0` | 成功 |
| `1` | 資料來源讀取失敗或 Telegram 發送失敗；已取得的資料照常保存 |
| `2` | 設定錯誤、技術棧清單格式錯誤、`TELEGRAM_THREAD_ID` 不合法或 `--backfill-days` 不在 1 到 90，沒有執行任何工作 |
| `130` | 步驟逾時或 workflow 被取消，執行被中斷 |

## 疑難排解與已知限制

- **推播晚到**：要準時收到時，用外部的 cron 服務呼叫 [`workflow_dispatch`](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event) 觸發 `Hourly` 與 `Daily`，GitHub 的排程留作備援，不會重發。`Hourly` 每小時在第 45 分之後觸發一次就夠。
- **我的技術棧無法儲存**：先複製清單，再檢查瀏覽器的網站儲存權限與可用空間。
- **今日頁的來源停更提醒**：來源讀取失敗，CVE 或 KEV 超過 12 小時沒有更新，或 EPSS 資料日期比今天早超過 2 天。workflow 失敗時，有設定 Telegram 的群組會收到失敗通知。
- **CVE 標題一直是英文**：還沒有譯文時顯示原文，每天執行時補翻，每次最多 `translation.max_per_run` 則。
- **詳細頁說「找不到」**：網站只收錄符合推播規則的 CVE；關注 CVE 保留到最後一個事件後 90 天。
- **技術棧漏報**：產品名稱的寫法不一致時比對不到。上線後用近期 CVE 檢查清單，把漏掉的寫法加進 `match`。
- **重複推播**：Telegram 沒有確認收到時，下次執行會整則重發，所以同一則訊息有時會收到兩次。[不補發的訊息](#技術棧特別關注)除外。

## 資料授權與致謝

- CVE 紀錄來自 [CVE Program](https://www.cve.org)（[使用條款](https://www.cve.org/Legal/TermsOfUse)），透過 [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) 取得，包含 CNA 與 CISA ADP（Vulnrichment）的內容。
- KEV 來自 CISA 的 [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)。KEV 的期限是美國聯邦機關的修補期限，這裡只當作急迫程度的參考。
- EPSS 分數來自 [FIRST](https://www.first.org/epss/)（Exploit Prediction Scoring System），依 FIRST 的要求標示來源。

## 開發

設計、資料格式、規則與測試見 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。

## 授權

[MIT](LICENSE)
