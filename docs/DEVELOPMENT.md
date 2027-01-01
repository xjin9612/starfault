# 開發說明

本文件說明開發環境、資料格式、規則與執行流程。使用方式見 [README](../README.zh-TW.md)。

## 開發環境

需要 [uv](https://docs.astral.sh/uv/) 與 Python 3.14（版本寫在 `.python-version`，本機與 CI 的 uv 都讀這一份）。相依套件依 `uv.lock` 安裝：

```sh
uv sync --locked
```

提交前四項檢查都要通過，與 CI 相同：

```sh
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

改了 `web/`、`site.py` 或網站資料的格式時，另外跑瀏覽器測試。第一次執行前先下載 Chromium：

```sh
uv run playwright install chromium
uv run pytest -m e2e
```

檢視網站的外觀：用瀏覽器測試的虛構資料建置繁中與英文網站，開啟 `http://localhost:8000/zh-TW/` 與 `http://localhost:8000/en/`。資料的「今天」固定在 fixture 的日期，所以會顯示來源停更的提示。

```sh
uv run python -m scripts.preview
```

用真實資料預覽：先依序執行 `kev`、`cve`、`epss` 建立 `state/`，再產生網站並起本機 server，開啟 `http://127.0.0.1:8000`。`web/` 裡除了 `index.html` 以外的檔案直接讀原始檔，存檔後重新整理就看得到；改了 `web/index.html` 或 Python 端要重跑 `starfault site`。

```sh
uv run starfault kev
uv run starfault cve --backfill-days 3
uv run starfault epss
uv run starfault site
uv run python -m scripts.serve --site _site
```

`tests/fixtures/` 的真實資料節錄可以用 `uv run python scripts/refresh_fixtures.py` 重新下載。更新後跑一次 pytest，依實際值調整斷言。

README 的截圖 `docs/screenshots/<en|zh-TW>/` 由下面的指令產生：用瀏覽器測試的虛構資料（`tests/e2e/fixture_data.py`）建置網站，再截取今日頁與 CVE 詳細頁。需要先下載 Chromium。改了 `web/` 的外觀時重新產生。

```sh
uv run python -m scripts.screenshot
```

## 相依套件

- 直接相依寫在 `pyproject.toml`，開發用的工具在 `[dependency-groups] dev`。
- `uv.lock` 由 `uv lock` 產生，不手動編輯。改了 `pyproject.toml` 後執行 `uv lock`，兩個檔案一起 commit。
- CI 與 workflow 都用 `uv sync --locked`：`uv.lock` 與 `pyproject.toml` 不一致時直接失敗，安裝時依 `uv.lock` 驗證 hash。建置 starfault 本身用的 setuptools 由 uv 另外下載，不在驗證範圍內。
- Dependabot 每月檢查 uv 套件與 GitHub Actions 的更新（`.github/dependabot.yml`），各自合成一個 PR，新版發布滿 7 天才提議。

## repo 結構

```
config.toml               門檻、翻譯、技術棧門檻、站台設定
watchlist.example.toml    技術棧清單的格式範例（虛構內容）
src/starfault/            抓取、解析、狀態、網站資料產生、通知
state/                    狀態檔，由 workflow commit
web/                      前端：index.html、style.css、i18n.js、app.js；shared/ 是三站共用的外殼，family/ 是頁尾的家族 icon
assets/                   icon、社群分享圖、bot 頭像
scripts/                  開發用腳本
docs/                     開發說明、設計規則（DESIGN.md）、頁面規格（pages.md）、README 截圖
tests/                    pytest；fixtures/ 是真實資料的節錄；e2e/ 是瀏覽器測試
```

## 模組

| 模組 | 責任 |
|---|---|
| `config` | 讀取並驗證 `config.toml` |
| `http` | 抓取資料來源的共用 HTTP client：逾時、重試 |
| `records` | 解析 CVE JSON 5 紀錄：CVSS、標題、受影響產品、CWE、參考連結 |
| `cvelist` | 讀取 cvelistV5 的 delta release 與單筆紀錄 |
| `kev` | 讀取並解析 KEV 目錄 |
| `epss` | 讀取並解析 EPSS 每日 CSV |
| `state` | `state/` 底下各檔案的格式與讀寫 |
| `jsonio` | JSON 檔的固定格式與原子寫入 |
| `track` | 把新資料套用到狀態檔：每日新 CVE、關注清單、KEV 快照、EPSS |
| `view` | 網站收錄的 CVE 與收錄原因，網站與推播共用 |
| `site` | 從狀態檔產生網站 |
| `site_dir` | 檢查輸出目錄，建好網站後整個換掉 |
| `site_page` | 填入 `index.html` 的語言、分享標籤、GitHub 連結與 css、js 的版本參數 |
| `watchlist` | 技術棧清單的讀取與產品比對 |
| `notify` | KEV 即時推播與每日摘要 |
| `messages` | Telegram 訊息的文字（zh-TW、en） |
| `telegram` | 發送 Telegram 訊息 |
| `translate` | 翻譯網站收錄的 CVE 標題與描述 |
| `gemini` | 呼叫 Gemini API 取得 JSON 回應 |
| `cli` | 命令列入口 |

`telegram`、`gemini` 與 starstrata 的同名模組相同。`translate` 的檔案格式與流程相同，差別是提示詞針對 CVE 內容、每次請求等待 60 秒、一批每多一則多等 5 秒（Gemini 與 Claude 相同），以及譯文長度超過原文 3 倍加 200 字元時不採用。

## 執行流程

```mermaid
flowchart TD
  subgraph hourly[hourly：每小時]
    K[kev：讀取 KEV，比對快照] --> P[push：推播 KEV 新增]
    P --> C[cve：讀取 CVE delta]
    C --> HC{KEV、已通知、確認結果或關注清單有變動?}
    HC -- 是 --> HP[commit 並 push state/]
    HC -- 否 --> HS
    HP --> HS[site：產生網站]
    HS --> HD[部署 GitHub Pages]
  end
  subgraph daily[daily：每天 UTC 22:17]
    DC[cve：補讀 end_of_day delta] --> E[epss：記錄分數與跨過門檻]
    E --> T[translate：翻譯]
    T --> G[digest：每日摘要]
    G --> DP[commit 並 push state/]
    DP --> DS[site：產生網站]
    DS --> DD[部署 GitHub Pages]
  end
```

- 兩個 workflow 共用 `concurrency` 群組 `state`，同時只有一個在改狀態檔。
- hourly 只在 KEV 快照、已通知清單、待確認的紀錄（`unconfirmed.json`）、確認到的版本（`confirmed.json`）或關注清單有變動時 commit。每日新 CVE 紀錄跟著一起保存；沒有 commit 時，下一次執行會從 delta 重新算出今天的紀錄。
- daily 在 `state/` 有變動時才 commit。
- 手動執行 daily 勾選 `site_only` 時跳過 `daily` job，改由 `site` job 用 repo 裡的狀態檔建置網站，再交給 `deploy`。不讀取資料、不翻譯、不推播、不 push，`backfill_days` 不生效。`site` job 失敗時不發 Telegram 通知；`deploy` 失敗照常通知。
- 推播在 commit 之前，已通知清單跟狀態一起 commit。

## 資料來源與解析

| 來源 | 讀取 | 取出的欄位 |
|---|---|---|
| CVE List | cvelistV5 的 hourly delta 與 end_of_day delta；單筆紀錄讀 `raw.githubusercontent.com` | `cveId`、`state`、`datePublished`、`dateUpdated`；CNA 的 `title`、`descriptions`（en）、`metrics`、`problemTypes`、`affected`、`references`；CISA ADP 的 `metrics`、`problemTypes`、`affected` |
| KEV | 整份 JSON | `catalogVersion`、`dateReleased`；每筆的 `cveID`、`vendorProject`、`product`、`vulnerabilityName`、`shortDescription`、`dateAdded`、`dueDate`、`knownRansomwareCampaignUse`、`forensicTriage`、`requiredAction`、`notes`、`cwes` |
| EPSS | `epss_scores-current.csv.gz` | `cve`、`epss`、`percentile`；檔頭的 `model_version` 與 `score_date` |

- 每個請求逾時 60 秒，最多嘗試 3 次。連線錯誤與 5xx 間隔 2、4 秒重試；404 與其他狀態碼不重試。GitHub 限流（403、429）時這次讀取失敗，下一次排程再讀。
- delta 不是 zip，或是 Python 讀不了的 zip 格式時，算讀取失敗。zip 裡個別紀錄損毀、加密、壓縮法不支援、不是 JSON、巢狀太深或超過 5 MB 時略過該筆，計入 log 的「略過格式錯誤」。

### cvelistV5 的 delta

- hourly release 的 tag 是 `cve_<UTC 日>_<HH>00Z`，asset `<UTC 日>_delta_CVEs_at_<HH>00Z.zip` 包含當天 UTC 0 時以來新增或更新的全部紀錄。
- 每天另有 tag `cve_<UTC 日>_at_end_of_day`，asset `<UTC 日>_delta_CVEs_at_end_of_day.zip` 包含整個 UTC 日的紀錄，隔天 UTC 0 時半左右發布。
- zip 裡是 `deltaCves/<CVE>.json`，每個 CVE 一個檔。
- `cve` 指令先讀今天最新的 hourly delta，再由新到舊讀取還沒讀過的 end_of_day delta（見「狀態檔」）。下載網址是固定格式，不呼叫 GitHub API。
- 同一次讀到同一個 CVE 的多個版本時，只用最新的。

### 解析規則

- CVSS 選用順序：CNA v4.0 > CNA v3.1 > CNA v3.0 > CISA ADP v3.1；記下 `version` 與 `source`（`vendor`／`cisa-adp`）。分數不在 0 到 10 之間時略過。
- 嚴重度依分數判定，不用紀錄裡的 `baseSeverity`：≥ 9.0 Critical、≥ 7.0 High、≥ 4.0 Medium、> 0 Low，沒有分數為 `none`。
- 標題：CNA 的 `title`；沒有時用 KEV 的 `vulnerabilityName`；再沒有時取描述第一句，最多 120 字。句點後接空白，再接大寫字母、數字、引號或左括號才算句尾，`e.g.`、`Inc.` 等縮寫除外。
- 描述取 `lang` 為 `en` 開頭的第一筆；沒有英文時取第一筆非空的描述。
- CWE 取 CNA 的 `problemTypes`；沒有時用 CISA ADP 的。
- 受影響產品：`vendor` 與 `product`，沒有 `product` 時用 `packageName`。版本摘要依 `versions[]` 組成：`lessThan` 寫成 `< X` 或 `V – < X`，`lessThanOrEqual` 寫成 `≤ X` 或 `V – X`，上界是 `*` 時寫成 `≥ V`，其他寫版本本身。版本 `0` 表示從最早的版本起，不列出。`lessThan` 的值，以及 `unaffected` 的單一版本或 `V` 起不受影響（`lessThan: *`）的 `V`，列為修補版本；`changes[]` 不讀。`versionType` 為 `git` 的項目、超過 40 字元的版本字串都不列。最多列 4 個，其餘以 `…` 表示。
- `cpes` 支援 CPE 2.3（`cpe:2.3:a:vendor:product:…`）與 2.2（`cpe:/a:vendor:product:…`），只用在技術棧比對。
- REJECTED 的紀錄從每日紀錄與關注清單移除。KEV 項目在關注清單只留下撤回的紀錄：網站與推播只用 KEV 的欄位，之後讀到撤回前的版本也不會加回來；離開 KEV 後刪除。格式錯誤的紀錄略過並計數，計數寫進 log。
- `cveId` 與時間的格式依 [CVE JSON 5 schema](https://github.com/CVEProject/cve-schema/blob/main/schema/CVE_Record_Format.json)：編號是 `CVE-`、4 位數年份與 4 到 19 位數，不符的紀錄算格式錯誤；年份不在 1900 到 2999 的時間當成沒有這一欄。
- 文字裡不成對的 surrogate 換成 `?`：它寫不成 UTF-8。

### KEV 欄位的實測結果

以 2026-11-25 的 KEV（`catalogVersion` 2026.11.25，1,796 筆）確認：

- 每一筆都有 `forensicTriage`，值是字串 `"Yes"` 或 `"No"`，不是布林值。2026-06-25 起才有 `"Yes"`，更早的項目都是 `"No"`。
- 2026-06 以後列入的 189 筆，期限只有 3 天（146 筆）或 14 天（43 筆）。`forensicTriage` 為 `"Yes"` 的 117 筆期限都是 3 天。
- `knownRansomwareCampaignUse` 是 `"Known"` 或 `"Unknown"`。
- 程式接受 `"Yes"`／`"No"` 與布林值。`forensicTriage` 缺漏或值無法辨識時當作 `false`，整份只記一行警告；`knownRansomwareCampaignUse` 無法辨識時當作 `false`，不記警告。
- 必要欄位（`catalogVersion`、`vulnerabilities`、各筆的 `cveID`、`dateAdded`、`dueDate`）缺漏時，`kev` 失敗並讓 workflow 發出失敗通知。未知欄位忽略。
- `vulnerabilities` 是空的，或筆數與 `count` 不符時同樣失敗，快照不變。被截斷的目錄若成為快照，恢復後整批會被當成新增。

### EPSS 檔案的實測結果

- `epss_scores-current.csv.gz` 轉址到當天的 `epss_scores-<日期>.csv.gz`。
- 第一行是 `#model_version:v2026.06.15,score_date:2026-11-25T12:00:23Z`，第二行是 `cve,epss,percentile`。
- 2026-11-25 的檔案 `Last-Modified` 是 13:30:36 UTC，共 412,861 筆。daily workflow 排在 UTC 22:17，留下足夠的延遲空間。
- `score_date` 的日期部分當作 EPSS 資料日期。
- CVE 編號轉成大寫後，沿用 CVE 紀錄的格式檢查。編號缺漏或格式錯誤時略過該列。`epss` 和 `percentile` 都須是 0 到 1 之間的數字。
- 整份檔案沒有有效列時，讀取失敗並保留既有分數與資料日期。有效列都在關注範圍外時，讀取仍算成功。

## 狀態檔

`state/` 會 commit 進公開的 repo。任何檔案都不得記錄技術棧清單的內容或比對結果。

| 檔案 | 內容 |
|---|---|
| `kev.json` | KEV 快照：`catalogVersion`、`dateReleased`、`count`、`items`（CVE → 精簡欄位），`pending`（偵測到新增、還沒推播成功的 CVE → 偵測日期），`epss_due`（偵測到新增、還沒成功讀過 EPSS 的 CVE，沒有時省略）與 `record_due`（推播處理時還沒有 CVE 紀錄的 CVE，沒有時省略） |
| `notified.json` | `{ "CVE-…": { "kev": "…Z", "epss": "…Z", "critical": "…Z" } }`：同一個 CVE、同一個原因只推播一次。不記錄技術棧原因 |
| `digest.json` | `last_day`：每日摘要處理到哪一天，技術棧段落讀取 delta 失敗時不前進；`kev_counted`：摘要的公開規則筆數算過到什麼時間為止推播的 KEV 新增；`daily_format`：`daily/` 的格式，`2` 是每列有 `matched` 欄位 |
| `cve_running.json` | `cve` 開始套用讀到的紀錄時寫入，執行完刪除。上一次 `cve` 中途停止時會留著，這時 `epss` 不比對 |
| `cvelist.json` | cvelistV5 的讀取進度。`eod_through`：讀過 end_of_day delta 的最後一個 UTC 日；`missing`：更早而還沒讀到 end_of_day 的 UTC 日，沒有時省略；`hours`：還沒讀到 end_of_day 的 UTC 日與今天 → 讀過的 hourly 涵蓋到當天幾時；`start`：開始連續讀取的 UTC 日，它到 `eod_through` 之間，`missing` 以外的日子都讀過 end_of_day；`since`：每日紀錄完整的第一天 |
| `sources.json` | 各來源最後一次成功的時間 `at` 與這次是否成功 `ok`；`cve` 另有 `data_at`：讀到的 delta 涵蓋到的時間 |
| `watch/<CVE>.json` | 關注清單每筆 CVE 的解析後紀錄。`epss_cross` 是 EPSS 收錄事件日，`epss_threshold` 是該日確認達到的門檻，`epss_dates` 保存各比對門檻的首次達標日。`epss_baseline` 是首次比對已達標的確認日，沒有時省略。`critical` 是符合 Critical 規則的日期。`cvss_cross` 是發布後才達到 `thresholds.cvss` 的日期。`no_epss` 是摘要要推播這筆 Critical 而它還沒有 EPSS 時的 EPSS 日期 |
| `daily/<YYYY-MM-DD>.json` | 當天（`site.timezone`）發布的全部新 CVE：`new` 每列 `[id, cvss, sev, cross, updated, matched, products, more, epss_baseline]`：`updated` 是套用的版本，版本不明時沒有；`matched` 是每日摘要上一次拿這筆比對技術棧時的分數，那時還沒有分數是 `-1`，還沒比對過時沒有；`products` 是比對過的受影響產品，每項 4 個字元（廠商與產品正規化後 SHA-256 的 base64url 開頭），依序接成一個字串；`more` 是 `1` 時，套用的版本有 `products` 以外的產品。`epss_baseline` 是首次比對已達標的確認日。後面沒有值的欄位省略，中間的寫 `null`。當天第一次有 CVSS 的 `rescored` 每列 `[id, cvss, sev]`；`baseline` 是還沒和 EPSS 比對過的晚到 CVE。保留 90 天 |
| `seen/<YYYY-MM-DD>.json` | 從這個 UTC 日的 delta 讀過的 CVE → 版本。只在有更早的日子還沒讀到 end_of_day 時保留 |
| `unconfirmed.json` | 可能不是最新版本而還沒套用的紀錄：CVE → `record`（解析後的紀錄）、`day`（讀到它的 delta 所屬的 UTC 日）、`tried`（向 `main` 分支確認而沒有結果的次數）。沒有時刪除；讀不出紀錄的項目略過並記警告，`day` 缺少或不是日期的項目以紀錄版本的 UTC 日計算 |
| `confirmed.json` | 向 `main` 分支確認到、比讀到的 delta 新的版本：CVE → 版本。delta 讀到同樣新的版本後刪除，超過 90 天的版本也刪除；沒有時刪除檔案 |
| `epss.json` | 最新 EPSS 檔的 `date`、`model`、`score_date` |
| `epss_waiting.json` | `threshold` 是 EPSS 門檻。`ids` 列出待完成收錄的 CVE。`cross` 依 CVE 保存各門檻的首次達標紀錄。`baseline` 依 CVE 保存首次比對已達標的確認日。清單為空時刪除 |
| `epss/<YYYY-MM-DD>.json` | 當天關注清單與 KEV 的 EPSS 分數 `{ "date": …, "scores": { CVE: [epss, percentile] } }`，詳細頁的走勢圖用。`epss.json` 的日期之後的檔案只有 `kev` 為新列入的 CVE 補上的分數。保留 30 天 |
| `translations.jsonl` | 譯文，格式與 starstrata 相同：每行 `key`、`lang`、`text`；`key` 是原文正規化空白後 SHA-256 的前 16 個十六進位字元 |
| `translation_failures.json` | 各 `key` 翻譯失敗的累計次數；沒有失敗紀錄時刪除 |

- 檔案格式固定：鍵依字母排序；前兩層每個項目一行，更深的層級寫成一行。內容不變時檔案不變。
- `daily/` 的 `cross` 是各校準門檻（見「門檻校準」）首次達到的 EPSS 日期，例如 `{"0.1": "2026-11-25"}`；都沒達到時為 `null`。日期是空字串表示第一次比對時已經達到，不知道何時跨過。
- 開始讀 delta 之前發布的 CVE 不寫進 `daily/`：那些日子只讀得到後來有更新的 CVE，數字不完整。`since` 記錄第一個完整的日子。從 UTC 日 D 的 0 時起連續讀取時，任何時區的 D+1 日都完整，所以 `since` 是第一個讀取的 UTC 日加一天。第一次執行時是執行當天的 UTC 日。
- `--backfill-days` 以 `site.timezone` 判斷 `since` 前一天的結束時間。補讀須讀完涵蓋該日的 UTC 每日檔。當天尚未結束的 UTC 日由正常排程補讀。
- 符合以下兩項時，`since` 提前至補讀起始日的隔天；否則維持原值。首次執行也適用。
  - 補讀起始日到 `since` 前一天的每日檔都讀到。
  - 補讀起始日之後先前讀過的檔案，這次都重讀到。`since` 之前發布的 CVE 要重新套用才會補上列。
- 只缺還沒讀過的 UTC 昨天時，不算缺檔：下次執行會讀。其他情況都記警告，不論 `since` 是否改變。請重新執行 `--backfill-days`，天數須涵蓋警告中的 UTC 起始日。
- `start` 在補讀起始日到原本的 `start` 之間每一天都讀到時，提前到補讀起始日。第一次執行就補讀時，沒讀到的日子列入 `missing`，`start` 是補讀起始日。沒有 `start` 的狀態檔以 `since` 的前一天計算。
- 每個 UTC 日各自記錄讀到哪裡，讀不到的日子不影響其他日子。`cve` 每次讀取：
  - 今天最新的 hourly。
  - 每個還沒讀到 end_of_day 的日子：先讀 end_of_day；還沒發布或這個檔案讀不了時，改讀比 `hours` 記下的新的 hourly。
- 還沒讀到 end_of_day 的日子每次執行都再試，最多保留 90 天。其中比 `eod_through` 早的列在 `missing`。
- 過去的日子每次最多下載 8 個檔案，由新到舊；`--backfill-days` 指定的日子另計。停跑很久時，分成幾次補齊。技術棧段落回溯 7 個當地日，最多跨 8 個 UTC 日：恢復的那一次就補到整個範圍，摘要才看得到範圍裡的更新。
- 連續 3 個檔案連線錯誤、5xx 或 429 時，當成服務無法使用，停止讀取，下次再讀。403 或內容不是 zip 是個別檔案的問題，只略過那個檔案：end_of_day 讀不了時照樣改讀那天的 hourly，這天仍算還沒讀到 end_of_day。
- 個別檔案讀不了時 `cve` 結束碼 `1`。例外只記警告：那天的 hourly 已經讀到 23 時，或先前就讀不到的日子。`--backfill-days` 指定的日子沒有例外。
- 同一筆 CVE 以 `dateUpdated` 比較先後，`daily/` 與 `watch/` 只會換成更新的版本。`updated` 是列套用的版本。`dateUpdated` 缺少或無效的紀錄，以來源涵蓋到的時間當作版本：delta 是檔案涵蓋到的時間，單筆紀錄是讀取的時間。
- 同一次讀到的檔案合併，同一筆 CVE 只用 `dateUpdated` 最新的；無法比較時用日子較晚的檔案裡的。
- 檔案會晚到：較早的日子的檔案，在讀過之後的日子才讀得到。讀過的版本不一定留在 `daily/` 或 `watch/`，例如已撤回，或發布日在 `since` 之前。所以還有日子沒讀到 end_of_day 時，`seen/` 記下它之後每個日子讀過的版本，只會換成更新的。晚到的檔案裡，比 `seen/`、`confirmed.json`、列或關注紀錄舊的紀錄略過。全部讀到之後刪除 `seen/`。
- 沒有更早的日子待讀時，不記今天的版本：hourly 包含當天稍早的全部紀錄，下次重讀就比對得到。
- 沒有版本紀錄的日子，要在同一次執行重讀到涵蓋先前讀過範圍的檔案，才比對得到。比對不到時，這天與更早的檔案這次不套用，下次再讀；一直重讀不到時就一直不套用。會遇到的情況：
  - `--backfill-days` 重讀的日子：它之後的每日檔要全部重讀到。`start` 之前的日子沒有讀過，讀不到時不擋更早的日子。
  - 換日後的昨天：要讀到 end_of_day，或不早於 `hours` 的 hourly。
  - 今天：先前讀過 hourly 而這次讀取失敗時，這次讀到的每日檔都不套用。
  - 沒有 `hours` 的狀態檔：由 `data_at` 推算各日讀到幾時，沒有 `data_at` 時用 `at`。`eod_through` 之後的日子最晚算到 23 時；`missing` 的日子一律算 23 時。
- 檔案所屬的日子或之後的日子，在 3 小時前的時段還有沒讀到的，裡面的紀錄不一定是最新版本。3 小時內還沒讀到是正常的延遲：hourly 每小時發布，end_of_day 在隔天 0 時半左右發布。
  - 這種紀錄若會加入關注清單、讓清單裡的項目第一次符合 Critical，或讓符合過 Critical 的項目的分數從門檻以下回到門檻以上，先向 cvelistV5 `main` 分支的單筆紀錄確認。`main` 沒有這筆，或 `main` 的版本比較舊時，套用讀到的；其他情況套用 `main` 的。
  - 讀取失敗、格式錯誤、內容不是這筆 CVE 時無法確認：整筆先不套用，`daily/` 的列也不寫，存進 `unconfirmed.json`，下次再確認。`cve` 仍算成功。
  - 缺的時段都讀到之後，`unconfirmed.json` 裡的紀錄不必確認就套用；期間讀到更新的版本時改用新的。
  - `main` 一直無法確認、缺的時段也一直沒讀到時，第一次符合 Critical 的紀錄滿 7 天後不再算 Critical，不必確認就套用，技術棧段落照常比對。會因為 KEV 加入關注清單，或回到 Critical 門檻以上的，一直不套用，也不會通知。
  - 步驟在寫入狀態檔的途中被中斷（逾時）時，下一次執行接著做完：待確認的紀錄先寫進 `unconfirmed.json`，確認到的版本先記進 `confirmed.json` 再套用。`unconfirmed.json` 裡的紀錄比 `confirmed.json` 記的版本舊，表示確認之後還沒套用完，下一次再向 `main` 確認一次。
  - `daily/` 由晚到早寫入：`rescored` 所在的日子不早於列的日子，先寫入，重做時不會因為列已經有分數而漏記。`datePublished` 改變而搬走的列，全部寫完才從原來的日子刪除；同一筆 CVE 因此在兩天都有列時，`cve`、摘要與網站都只取版本較新的那一列，下一次 `cve` 刪掉另一列。
  - 套用途中停止的 `cve` 重新執行完之前，`epss` 不比對，結束碼 `1`：列的發布日還沒更新完，會把不該算的列記成首次跨過。下載途中停止的還沒有任何變動，`epss` 照常比對。
  - 在任何一次寫入之前中斷，下一次讀到同樣的 delta 並套用之後，`daily/` 與摘要列出的都和沒有被中斷時相同。讀取進度不一定：刪除 `seen/` 的途中被中斷時，沒有版本紀錄的日子要重讀，`cvelist.json` 與 `seen/` 要多執行一兩次才一致。`tests/test_digest_stack.py` 逐一在每次寫入之前中斷；`tests/test_cve_model.py` 的 stopped 情境在隨機一次寫入之前中斷，其中一組只停在每日檔之間。
  - 每次最多確認 100 筆：查過次數少的優先，再依分數由高到低。連續 3 筆連線錯誤、5xx 或 429 時停止。
  - `main` 的版本比讀到的新時記進 `confirmed.json`：它還不在讀過的 delta 裡。之後讀到比它舊的版本略過；delta 讀到同樣新的版本後，改由讀取進度與 `seen/` 比對，不再留著。
  - 其他紀錄照常套用，之後讀到更新的版本時更正。

```mermaid
flowchart TD
    F[讀到某一天的 delta] --> B{這天與之後的日子<br>讀過的版本都比對得到？}
    B -- 否 --> W[這次不套用，下次再讀]
    B -- 是 --> M[與這次讀到的其他檔案合併<br>同一筆 CVE 取最新的]
    M --> V{比 seen/、confirmed.json、<br>每日列或關注紀錄的版本舊？}
    V -- 是 --> S[略過]
    V -- 否 --> E{這天或之後的日子<br>3 小時前還有時段沒讀到<br>而且會新增關注或 Critical？}
    E -- 否 --> A[套用到 daily/ 與 watch/]
    E -- 是 --> C{main 分支的單筆紀錄}
    C -- 讀得到或沒有這筆 --> N[取較新的版本<br>main 的較新時記進 confirmed.json] --> A
    C -- 無法確認 --> U[存進 unconfirmed.json<br>下次再確認]
    A --> R[記下這天讀到幾時<br>還有更早的日子待讀時記下版本]
```

- `rescored`：前一次執行記下的未評分 CVE，之後的紀錄有了 CVSS，就寫進 `dateUpdated` 那天的 `rescored`。同一個 CVE 只記一次。
- `cvss_cross`：`new` 裡的列原本未評分或低於 `thresholds.cvss`，之後的紀錄達到門檻時，記錄 `dateUpdated` 那天。只在還沒符合 Critical 時記錄，同一個 CVE 只記第一次。`new` 沒有的 CVE（保留期間外或 `since` 之前發布）看不出之前的分數，不記錄。
  - 同一筆更新把發布日改到 `since` 之前時，列移除，這次仍然記錄。
  - 同一次讀到的多個版本只看最新的：停跑期間先發布、後來才升到門檻的 CVE 看不出升過分，不記錄。
- REJECTED 的 CVE 從 `new` 與 `rescored` 移除。`datePublished` 改到另一天時，列搬到新的日子。
- 發布日早於昨天才寫入的列（backfill 或停跑後補讀）列入 `baseline`。下一次 EPSS 只記錄這些列已達到的門檻，日期留空：不算首次跨過，不進每日摘要，也不算進門檻校準。跨過 `thresholds.epss` 的照樣加入關注清單，`epss_cross` 是那次的 EPSS 日期。
- `matched`：每日摘要拿一筆 CVE 比對技術棧之後，在它的列記下比對時的分數，有沒有命中都記。
  - 摘要只看每一列現在的內容，決定這次輪到哪些列：
    - `matched` 還沒有值的列輪到；今天的列等明天。
    - `matched` 有值的列，分數達到 `watchlist.cvss` 而 `matched` 低於門檻時再輪到一次。
    - `more` 是 `1` 的列，還沒有分數或分數達到 `watchlist.cvss` 時再輪到：`cve` 套用的版本多了沒比對過的產品。
  - 因為多了產品而輪到時，只列新命中的清單產品。紀錄裡比對過的產品已經命中的不再列，例如之後才補上 CPE。`products` 也記下比對時的 KEV 產品。
  - 所以清單裡的一項產品，同一筆 CVE 最多列兩次：還沒有分數時一次，達到門檻時一次。列出過門檻以上的分數之後，分數降下再升回來也不再列。有兩個例外：
    - 產品名稱被改寫，而且新舊寫法都命中同一項時，再列一次。狀態檔只記產品的雜湊，看不出舊寫法命中過哪一項；哪一項命中過是比對結果，不能記。
    - 列出過門檻以上的分數之後，分數撤掉、同時補上的產品以「未評分」列出；分數補回時不再列。
  - 列被移除（讀到撤回，或發布日改到收錄範圍之外）之後又寫入時，重新計算。
  - 回溯範圍是今天往前 7 天；`digest.json` 還沒有 `last_day` 時只有昨天。列的日子與 `updated` 的日期都早於範圍時不比對，在 `matched` 記下目前的分數：之後分數升到門檻才輪到；`more` 清掉，之後套用的版本仍有沒比對過的產品時才輪到。沒有 `updated` 的列改看它在 `rescored` 的日子。
  - `cve` 寫入列時不判斷要不要比對，由摘要依列當時的內容決定。停跑或 `--backfill-days` 之後才寫入的列、撤回後重新發布的 CVE 也一樣：列的日子早於範圍、套用的版本在範圍內的，照常比對。
  - 沒有和清單比對就記下 `matched` 的列沒有 `products`，之後多了產品也不輪到：分數低於門檻、超出回溯範圍，或沒有技術棧清單。`daily_format` 升級前比對過的列也是。
  - `datePublished` 改到另一天時，`matched`、`products` 與 `more` 跟著列走。
- `digest.json` 的 `daily_format` 不是 `2` 時，`cve`、`epss`、`digest` 先把 `daily/` 改成每列有 `matched` 的格式。那樣的檔案的列只有前四欄，另以 `late` 記錄 `last_day` 以前的日子裡還沒比對的 CVE：
  - `last_day` 以前的日子裡，不在那天 `late` 的列當成以目前的分數比對過。
  - CVE 列在其他日子的 `late`，或 `last_day` 之後的 `rescored` 時，當成比對時還沒有分數：達到門檻時會列出。
  - 補完記下 `daily_format` `1`，刪除 `late` 之後記下 `2`。中途停止時下一次接著做，結果相同。
- `data_at` 取自檔名：hourly 是該整點，end_of_day 是隔天 UTC 0 時。讀到涵蓋時間更晚的檔案才前進，內容是零筆也算；沒有任何檔案或重讀舊檔時不變，`cve` 仍算成功。

### 關注清單

- 加入條件：列入 KEV、EPSS 首次跨過 `thresholds.epss`（發布 `epss_window_days` 天內）、符合 Critical 規則。
- 保留到最後一個事件（發布、跨過門檻、符合 Critical）後 90 天；KEV 項目永遠保留。
- 每次讀到 delta 時更新已在清單裡的紀錄。
- KEV 項目沒有完整紀錄時，`kev` 每次最多請求 100 筆單筆紀錄，待推播的優先，再依列入日期由新到舊。cvelistV5 沒有或 REJECTED 的也計入 100 筆；REJECTED 的留下撤回的紀錄，之後不再請求。連續 3 筆連線錯誤、5xx 或 429 時停止；403、格式錯誤或內容不是該 CVE 的紀錄只略過該筆。第一次執行約需 18 次 hourly 才能補齊。補齊前，詳細頁改用 KEV 目錄的描述、廠商、產品與 CWE。
- EPSS 跨過門檻後，先將 CVE 記入 `epss_waiting.json`。取不到紀錄或收錄中斷時，下次再試。分數跌回門檻以下也一樣。發布超過 `epss_window_days` 天後不再試。
- 重跑時，先用待補紀錄補齊每日列，再比對當天分數。新達到的門檻才使用當天日期。待補項目以關注紀錄的 `epss_threshold` 判斷收錄是否完成。
- `cve` 清理每日紀錄前與 `epss` 比對後，從保留中的每日列補齊各門檻的達標日。包含收錄後才跨過的較高門檻。建置網站時只在記憶體補齊。
- 缺少 `epss_threshold` 時，採用每日列 `cross` 中與 `epss_cross` 同日或首次比對已達標的最高門檻。
- 首次比對已達標時，每日列以 `epss_baseline` 保存確認日。即使只達到較低的校準門檻，也保存確認日。收錄時將確認日複製到關注紀錄。缺少確認日才採用 `epss_cross`。
- `cross` 和 `epss_dates` 以空字串標示跨越日期不明。網站顯示確認日，不計入近 7 天的跨越筆數。延後收錄時，保留期仍從收錄日算。
- 已因 EPSS 收錄的 CVE，依目前門檻或較高門檻的紀錄判定。只有較高門檻的證據時，採用最早確認日。沒有達標證據時，不列入 EPSS。
- `epss_window_days` 限制新比對。關注紀錄保留至最後一個事件後 90 天，包含後續跨過的較高門檻。調低門檻時，網站的收錄期限仍計入原事件日。
- 尚未收錄的 CVE 須在比對時達到新門檻。其他門檻的待補紀錄不適用。已因 EPSS 通知過的 CVE 不再通知。

## 規則

| 規則 | 條件 | 推播 |
|---|---|---|
| KEV 新增 | 與前一次快照相比新增的 CVE | 每則一個 CVE，有通知音，附「詳細頁」「CISA KEV」按鈕 |
| EPSS | 發布 `epss_window_days` 天內，EPSS 首次 ≥ `thresholds.epss` | 每日摘要 |
| Critical | CVSS ≥ `thresholds.cvss`，起算日 7 天內，還沒有 EPSS | 每日摘要 |
| 技術棧 | 命中技術棧清單，CVSS ≥ `watchlist.cvss` 或未評分 | 每日摘要最上面的段落 |

- 門檻比較都含等號。
- 技術棧規則在 CVE 發布日的摘要比對一次。之後 CVSS 從沒有分數或低於 `watchlist.cvss` 達到門檻時，或紀錄補上其他受影響產品時，再比對一次。
- 「幾天內」依 `site.timezone` 的日期計算，含當天：7 天內是今天往前 6 天到今天。EPSS 規則以 EPSS 資料日期代替今天。
- Critical 的起算日是發布日；有 `cvss_cross` 時取兩者較晚的一天。`datePublished` 之後改到 `cvss_cross` 之後時，起算日是新的發布日。
- EPSS 跨過後又跌回、再跨過，不算新的跨過。
- Critical 規則在有 EPSS 分數後不再推播。例外：`cvss_cross` 比發布日晚 7 天以上的 CVE 不看 EPSS，已因 EPSS 推播過的除外。
- `epss` 比對完分數後，或讀取失敗、沒有比對時，這次執行的摘要要推播的 Critical 裡還沒有 EPSS 的記下 `no_epss`，到推播成功為止都算還沒有 EPSS：摘要沒有發成功時，下一次不因為這時有了分數而略過。`epss` 執行到一半被中斷時不記：同一次的摘要又沒有發成功的話，隔天有了分數就不再推播。
  - 今天的摘要已經發過公開規則時不記（備援排程）：之後才輪到的 CVE，推播時再看有沒有 EPSS。
  - daily 整天沒有執行的日子沒有比對，隔天已經有分數的 CVE 不推播。向 `main` 確認而晚一兩天才套用的 Critical 也一樣。
- KEV 第一次執行只建立快照，不推播。
- 新列入 KEV 的 CVE 記進 `kev.json` 的 `epss_due`。`kev` 為其中還沒有保存分數的 CVE 讀取 EPSS 檔，記在那份檔案的日期：推播與網站顯示的是當時的分數。讀取成功才清掉 `epss_due`；失敗只記警告，下一次 `kev` 再讀。還在 `epss_due` 的 CVE 推播時不寫 EPSS，讀過而沒有分數的才寫「尚無 EPSS」。
- 推播處理時還沒有 CVE 紀錄的（取不到，或 cvelistV5 還沒有），只用 KEV 的欄位比對技術棧，記進 `kev.json` 的 `record_due`，不等紀錄。
  - `kev` 每次照樣請求紀錄。取得之後的 `push` 再比對一次，命中 KEV 的欄位沒有命中的產品時再發一則，全發模式也是。
  - 比對過就移出 `record_due`，離開 KEV 的也移出。這一則發送失敗時不補發：只有命中時才發送，重試會透露有命中。
- 推播失敗或未設定 Telegram 時，KEV 新增留在 `pending`，下次重試；超過 7 天的不再推播，log 記下筆數。
- 訂閱模式（`watchlist.subscribe` 且有清單）：
  - KEV 新增只發命中技術棧的；沒命中的照樣寫入 `notified.json`、移出 `pending`。
  - 每日摘要只列技術棧段落與命中的 EPSS 跨過，最後一行是 KEV 新增、EPSS、Critical 的筆數；三類的項目照樣寫入 `notified.json`。有技術棧段落或命中的 EPSS 時有通知音。
  - KEV 新增算的是上一次摘要算過之後推播過的項目，依 `notified.json` 的時間；算到什麼時間記在 `digest.json` 的 `kev_counted`。列入日那天的摘要發出之後才偵測到的項目算進下一次；技術棧段落讀取失敗而重新處理同樣的日子時，不再算一次。
  - 沒有 `kev_counted` 時，算摘要涵蓋的日子裡列入的。
  - 發送失敗時不丟出、照常寫入，結束碼 0：只有命中時才發送，失敗與重試會透露有命中。發送途中被中斷時也照常寫入，`pending` 裡其餘的項目不發送、同樣寫入，再以結束碼 `130` 結束。log 只寫處理的筆數，不寫發送幾則。`tests/test_privacy.py` 兩種模式都檢查。

## 技術棧特別關注

清單只用於 Telegram 推播。來源依序是環境變數 `STARFAULT_WATCHLIST`（workflow 取自同名 secret）與 `--watchlist` 指定的檔案（預設 `watchlist.toml`，不進版控）；都沒有時不比對。格式見 `watchlist.example.toml`：

```toml
[[product]]
name = "Example Proxy"            # 顯示用
match = ["example proxy", "exproxy"]   # 產品名稱的寫法，至少一個
vendors = ["example labs"]        # 選填：限定廠商
note = "前端代理"                  # 選填：顯示在推播
```

- 格式錯誤時 `push` 與 `digest` 結束碼 `2`。錯誤訊息只寫行號或第幾個項目，不寫內容。
- 清單檔與 `config.toml` 要存成 UTF-8，開頭的 BOM 會略過；其他編碼算格式錯誤。
- 正規化：小寫，標點與底線換成空白後切成詞。
- `match` 必須以完整詞出現在產品名稱裡：`quillstore` 不會命中 `quillstoreson`。有 `vendors` 時，廠商名稱也要以完整詞包含其中之一，用來排除同名產品。
- 比對對象：CNA 與 CISA ADP 的 `affected[].vendor`／`product`、`cpes` 的 vendor 與 product、KEV 的 `vendorProject`／`product`。只比對產品，不看版本。
- 每日摘要的段落比對 `daily/` 裡輪到的列，規則見「狀態檔」的 `matched`。已經沒有每日列的 CVE（發布日改到收錄範圍之外）不比對。
- 以比對用的紀錄的分數判斷與顯示，比對後把這個分數記進 `matched`。`rescored` 記的是第一次的分數，不用它。摘要讀到的版本比 `cve` 套用的新時，之後 `cve` 套用同一個版本不會再列一次；摘要讀到的分數低於門檻、`cve` 之後套用的版本在門檻以上時，照樣再輪到。
- 比對用的完整紀錄重新從 delta 讀取：從輪到的列裡最早的 `updated` 那天讀到今天，不早於回溯範圍的第一天；沒有輪到的列時不讀取。
  - 沒有 `updated` 的列用它在 `rescored` 的日子，也沒有時用列的日子。
  - 還有列讀不到紀錄時，補讀回溯範圍裡更早的日子。版本的日期不一定是它所在的 delta 的日子：沒有 `dateUpdated` 的紀錄以 delta 涵蓋到的時間當版本，end_of_day 的是隔天 0 時。
  - 同一筆 CVE 兩次都讀到時用版本較新的；一樣新時用先讀到的，也就是日子較晚的 delta 裡的。
  - 讀不到紀錄的列不變，下次再輪到。每日紀錄的分數低於 `watchlist.cvss` 的不必讀到紀錄，直接記下比對過。
  - 讀到的比每日紀錄舊時，改用關注清單的紀錄，限網站收錄的 CVE（關注 CVE 頁與 KEV 頁）；沒有時，這一列同樣不變，不顯示舊的分數與修補版本。
  - 讀到撤回的版本時，這一列也不變。`cve` 讀到撤回時移除這一列；沒讀到而之後重新發布的，下次照樣比對。
- 沒有技術棧清單時不讀取紀錄，各列照樣記下 `matched`。
- 重新讀取今天或昨天的 delta 失敗時，摘要略過技術棧段落，其他段落照常發送；`last_day` 與各列的 `matched` 不變，結束碼 `1`。更早的日子讀取失敗時只略過那天。
- 每一筆附上命中的受影響產品的受影響版本與修補版本：各產品的合在一起，去掉重複的，各最多列 4 個，其餘以 `…` 表示。版本字串本身含逗號時，整個字串算一個。改用關注清單的紀錄時，每項產品的版本摘要算一個。單行超過 Telegram 一則訊息的 4096 字元時會被硬切，切點不會避開 HTML 實體與標籤。
- KEV 推播用同一份清單比對 KEV 欄位與 CVE 紀錄，命中時加一行「命中你的技術棧」。
- EPSS 段落的項目命中時，在該行加註命中的產品。
- 推播連結：CVE 在網站有收錄就連詳細頁；只因技術棧命中的 CVE 連 CVE.org 與 NVD。
- 翻譯只處理網站收錄的 CVE，只因技術棧命中的 CVE 不會出現在 `translations.jsonl`。
- 網站的「我的技術棧」（見 [pages.md](pages.md)）在瀏覽器以同樣的規則比對，和這份清單無關。`tests/fixtures/stack_match.json` 的案例由 `tests/test_watchlist.py` 與瀏覽器測試共用，兩邊結果必須一致。

公開輸出（log、`state/`、網站、commit 訊息）不得出現清單內容與比對結果。`tests/test_privacy.py` 用虛構清單跑完 hourly 與 daily 的全部指令，再用一份不會命中的清單跑一次。兩次的 log、結束碼、`state/`、網站、送去翻譯的文字與向資料來源發出的請求必須完全相同，清單的字串也不得出現。公開規則沒有項目、摘要只剩技術棧段落，以及備援排程補發晚到的 CVE，兩種情況另外比對，包括發送失敗。只在命中時才發送的訊息在發送途中被中斷時，`state/` 也要和沒有命中時相同，待推播清單裡排在後面的項目也一樣。

## 網站資料

`starfault site` 在輸出目錄旁的暫存目錄建好網站，再整個換掉輸出目錄：複製 `web/`、`assets/icon.svg` 與 `assets/social-preview.png`，填入 `index.html`，寫出 `data/`，最後放一個空的標記檔 `.starfault-site`。JSON 檔整份寫成一行。

- 只取代空目錄或有 `.starfault-site` 的目錄；其他情況（有其他檔案、是檔案、是 symlink）拒絕，結束碼 `2`。
- 輸出目錄與 `state/`、`web/`、`assets/` 重疊（相同或互相包含）時拒絕，結束碼 `2`。
- 建置失敗時，輸出目錄維持原樣，暫存目錄刪除。
- 舊網站先改名成備份目錄，新網站換上後才刪除；刪不掉時留下 `.<輸出目錄名稱>-*-old`。

| 檔案 | 內容 |
|---|---|
| `meta.json` | `generated_at`、`locale`、`timezone`、`today`、`translation`（目標語言或空字串）、`thresholds`（`epss`、`cvss`、`epss_window_days`、`stack_cvss`、`calibrating_until`）、`sources`（`cve`／`kev`／`epss` 的 `at`、`ok`；CVE 另有 `data_at`，KEV 另有 `version`、`count`，EPSS 另有 `date`） |
| `cves.json` | `items[]`：`id, title, title_tr, vendor, product, published, cvss{score, version, sev, source} \| null, epss{s, p, date} \| null, epss_cross, cvss_cross, kev{added, due, ransomware, triage} \| null, reasons[], products`；最新事件在前 |
| `kev.json` | `items[]`：`id, title, title_tr, vendor, product, products, cvss, epss, added, due, ransomware, triage`；列入日期新的在前 |
| `cve/<CVE>.json` | `id, desc, desc_tr, cvss{…, vector}, cwe[{id, name}], affected[{vendor, product, versions, fixed}], references[{url, tags}], epss_hist[{d, s, p}], kev{…, action, notes} \| null, timeline[{date, type}]` |
| `daily.json` | `days[]`：近 30 天 `{ date, total, sev{critical, high, medium, low, none} }`；第一筆每日紀錄之前的日子不列 |
| `stats.json` | 門檻校準：`window{from, to, days, new_cves}`、`epss[{t, per_day}]`、`cvss[{t, per_day}]`、`kev_per_day` |

- `cves.json` 收錄 KEV 與關注清單中，最後一個事件（發布、列入 KEV、EPSS 跨過門檻、CVSS 達到門檻）在近 90 天內、符合任一原因的 CVE。
- `reasons`：`kev`（在 KEV）、`epss`（已確認達到目前門檻）、`critical`（曾符合 Critical 規則且 CVSS 仍 ≥ 門檻）。
- `cves.json` 的 `epss_cross` 是目前門檻的首次達標日。與原事件日不同時，另存 `epss_event` 供排序與篩選。首次日期不明時，`epss_cross` 採用確認日，另加 `epss_observed: true`。時間軸以 `epss_observed` 標記確認日。
- `cvss_cross`：關注清單的 `cvss_cross`，沒有時為 `null`。
- 今日頁的 KPI、分頁徽章與三個清單由前端依 `meta.timezone` 換算的今天計算，跨過午夜後不必等網站重新產生。Critical 清單只算起算日在 7 天內的。
- 分頁開著超過 10 分鐘後，換頁時重新讀取資料，停更判定才不會用到舊的 `meta.json`。
- `*_tr` 只在設定了翻譯且有譯文時輸出。
- `products`：`vendor`、`product` 以外的 `[vendor, product]`，來自 KEV、CNA、CISA ADP 與 CPE，不重複；沒有時省略。網站「我的技術棧」比對用，比對對象與 Telegram 的技術棧比對相同。
- `cve/<CVE>.json` 為 `cves.json` 與 `kev.json` 的每一筆產生。KEV 項目沒有完整紀錄時，描述、廠商、產品、CWE 取自 KEV，參考連結取 `notes` 裡的網址。
- `epss/` 只保存已在關注清單或 KEV 的 CVE。時間軸的「第一次有 EPSS」只在 CVE 因 Critical 或 KEV 開始保存的日子不早於保存的第一天、且早於走勢第一天時列出；因 EPSS 跨過才加入的 CVE 不知道更早的分數，不列出。
- `index.html` 的填入位置：`<html lang>`、`<!-- site:meta -->`，以及頁尾三段 `<!-- site:repo-link -->`、`<!-- site:starstrata-link -->`、`<!-- site:starcore-link -->`（各到對應的 `<!-- /site:… -->`）。repo 依序取 `GITHUB_REPOSITORY` 與 git 的 `origin` remote；取不到 repo、或 `starstrata.url`、`starcore.url` 是空字串時，移除對應那段。
- `index.html` 引用的本地 `.css`、`.js`（含 `shared/` 子目錄）網址加上 `?v=` 與檔案內容 SHA-256 的前 10 碼。檔案一改網址就變，瀏覽器不會沿用 GitHub Pages 快取的舊檔。
- `data/*.json` 的網址沒有版本參數，前端讀取時帶 `cache: 'no-cache'`，每次向伺服器確認是否更新。

### 門檻校準

`stats.json` 看最近 7 個完整的日子（昨天往前 7 天）：

- `epss`：校準門檻 1%、5%、10%、20%、50%（設定的門檻不在其中時另外加入）。每個門檻的則數是 `daily/` 中發布 `epss_window_days` 天內的新 CVE，`cross` 記錄的首次達到日期落在期間內的筆數。
- `cvss`：校準門檻 9.0、9.5、10.0（同上）。則數是期間內每天的新 CVE 與 `rescored` 中，分數達到門檻的筆數；補上分數的 CVE 只算在補上分數那天。這是近似值：不排除已經有 EPSS 的 CVE。
- 平均以期間內有每日紀錄的天數為分母，`window.days` 記錄這個天數。
- `kev_per_day`：期間內列入 KEV 的筆數除以 7。

## 前端

與 starstrata 同一套做法：純 HTML/CSS/JS，不經過建置，不載入外部字型或 CDN。視覺與元件沿用 starstrata 家族的設計，`web/` 是唯一的實作。設計規則見 [DESIGN.md](DESIGN.md)，頁面規格與驗收清單見 [pages.md](pages.md)。

- `web/shared/` 是三站共用的外殼：`base.css` 是基礎樣式與共用元件，`shell.js` 是資料快取、主題、搜尋下拉等工具。三站的內容相同，不在本站修改。
- 介面文字只寫在 `i18n.js`，兩種語言的 key 與變數必須相同。`tests/test_web_files.py` 檢查 key 一致、程式用到的 key 都存在、英文沒有中文。
- 介面語言取自 `site_page` 寫入的 `<html lang>`。
- 插入 HTML 的資料一律先經過 `esc()` 跳脫。
- 「今天」依 `meta.timezone` 換算瀏覽器的現在時間。
- 各來源的 `ok` 為 `false` 時顯示停更。CVE 的 `data_at` 或 KEV 的 `at` 距今超過 12 小時也算停更。EPSS 的資料日期比今天早超過 2 天也算停更。從未成功讀取的來源，提醒寫「還沒有讀取成功」，「關於資料」頁的最後更新顯示 `—`。
- 搜尋範圍是 `cves.json` 與 `kev.json`；比對與排序規則見 [pages.md](pages.md)「搜尋」。
- 我的技術棧未儲存的編輯存在 sessionStorage（`starfault-stack-draft`），與清單一樣不送出、不寫進網址。
- 參考連結的標籤只顯示 `i18n.js` 有對應文字的，其他標籤不顯示。
- 繪製完成後，`#view` 的 `data-hash` 寫入目前網址；瀏覽器測試用它等待換頁完成。
- `web/family/` 的 icon 是複本，來源換 icon 時要重新複製：`starstrata.svg`、`starcore.svg` 來自各 repo 的 `assets/icon.svg`；`observatory.svg` 是地層觀測站的群組頭像。
- `pctText` 與 `cveHref` 和 `view.pct_text`、`notify.detail_url` 一致，`tests/test_web_files.py` 檢查兩邊；改其中一邊時一起改。

## Telegram

- 用 Bot API `sendMessage`，`parse_mode` 為 `HTML`，關閉連結預覽。訊息中的資料都做 HTML 跳脫。
- 單則訊息超過 4,096 字元時依行分段（`split_message`），按鈕只附在最後一段。
- 每則訊息最多嘗試 3 次：連線錯誤與 5xx 間隔 1、2 秒重試；429 且 `retry_after` 不超過 60 秒時等待後重試。
- bot token 在請求網址裡。httpx 的 log 等級設為 WARNING，例外訊息也不帶網址。
- `TELEGRAM_THREAD_ID` 存成 repository variable，不存成 secret：GitHub 會把 secret 的值從 log 遮掉（[GitHub 文件](https://docs.github.com/en/actions/concepts/security/secrets)），`7` 這種短數字會讓 log 裡相同的數字都被遮掉。
- `TELEGRAM_THREAD_ID`：沒有設定或只有空白時不帶 `message_thread_id`；去掉前後空白後是正整數時每則訊息都帶上；其他值讓 `push` 與 `digest` 結束碼 `2`，不發送。
- KEV 推播與每日摘要都在發送成功後才寫入 `notified.json` 與 `digest.json`。發送失敗、job 逾時或被取消時不寫入，下次重發：寧可重複，不漏發。
- `sendMessage` 不是冪等，下列情況會重複發送：
  - Telegram 收下訊息但回應失敗。
  - 摘要分成多段時後段失敗，下次整份重發，包括已送出的段落。
  - 發送成功後、寫入狀態前 job 被終止。
- 摘要只有技術棧段落時，發送失敗照樣寫入 `digest.json`，結束碼 `0`，這則摘要不補發。不寫入與失敗的結束碼都公開，會透露有命中。發送途中被中斷時也照樣寫入。
- 未設定 `TELEGRAM_BOT_TOKEN` 或 `TELEGRAM_CHAT_ID` 時，`push` 與 `digest` 略過發送並回傳 `0`，狀態不變。
- 每日摘要一天一則。`last_day` 已經是昨天時，daily 的備援排程只比對之後才輪到的列：之後才讀到的 CVE，之後分數才升到門檻的，以及之後才補上其他受影響產品的。有命中時補發一則，內容只有技術棧段落；沒有輪到的列時不執行。讀取 delta 失敗而沒有推進 `last_day` 時，下一次執行重新處理。
- 每日摘要：三類都沒有時不發送，`last_day` 照常前進。「你的技術棧」有內容時有通知音，否則靜音。EPSS 資料日期比今天早超過 1 天時，摘要最後註明 EPSS 日期。
- 按鈕網址用 `site.url`；`site.url` 為空字串時不附網站按鈕，CVE 編號不加連結。

## 命令列

| 指令 | 作用 |
|---|---|
| `starfault kev` | 讀取 KEV，更新快照與待推播清單，補抓 KEV 的 CVE 紀錄與新列入項目的 EPSS 分數 |
| `starfault push` | 推播 KEV 新增 |
| `starfault cve [--backfill-days N]` | 讀取 cvelistV5 的 delta，更新每日新 CVE 與關注清單；`--backfill-days` 改為重新讀取今天以前 N 個 UTC 日，還沒補讀的日子一併讀取 |
| `starfault epss` | 讀取 EPSS，記錄分數與首次跨過門檻的 CVE |
| `starfault translate` | 翻譯網站收錄的 CVE 標題與描述 |
| `starfault digest` | 發送每日摘要 |
| `starfault site [--out _site]` | 產生網站 |

共用參數：`--config`（預設 `config.toml`）、`--state`（預設 `state`）、`--watchlist`（預設 `watchlist.toml`）。

`push` 與 `digest` 發送 Telegram 訊息，需要 `TELEGRAM_BOT_TOKEN` 與 `TELEGRAM_CHAT_ID`；`TELEGRAM_THREAD_ID` 可不設定。`translate` 需要 `GEMINI_API_KEY`，`translation.provider` 是 `anthropic` 時改為 `ANTHROPIC_API_KEY`。

| 結束碼 | 意義 |
|---|---|
| `0` | 成功 |
| `1` | 資料來源讀取失敗、Telegram 發送失敗，或上一次 `cve` 在套用途中停止時執行 `epss`；已取得的資料照常寫入。`cve` 照常套用讀到的 delta，比對不到先前讀過的版本的除外（見「狀態檔」）。`cve` 只在今天、第一次讀取的日子或 `--backfill-days` 指定的日子讀取失敗時算失敗，例外見「狀態檔」；重試 `missing` 的日子、重讀先前讀過的日子、向 `main` 分支確認失敗只記警告 |
| `2` | 設定錯誤、技術棧清單格式錯誤、`TELEGRAM_THREAD_ID` 不合法或 `--backfill-days` 不在 1 到 90，沒有執行任何工作 |
| `130` | 收到 SIGINT（步驟逾時或 workflow 被取消）。log 只記一行，不印呼叫堆疊：log 是公開的，停在哪一行會透露有沒有命中 |

`translate` 除了設定錯誤以外一律回傳 `0`，翻譯失敗只記警告。每次最多翻 `translation.max_per_run` 則；連續 3 批失敗時停止，累計失敗 3 次的文字排到最後，次數記在 `translation_failures.json`。提示詞要求模型把輸入當成資料，不照其中的要求做。模型設定在 `[translation]`。

log 會出現在公開 repo 的 Actions 頁面：不印技術棧名稱、命中的 CVE 與命中數。

已知限制：Actions 頁面公開每個步驟的耗時。只在命中時才發送的訊息要呼叫 Telegram，那個步驟會久一點，從耗時可以推測當次有沒有命中，看不出命中哪一項產品。沒有命中時也呼叫一次 Telegram 可以縮小差別，但 Telegram 出問題時會多一個失敗來源，所以不這樣做。

## GitHub Actions

| workflow | 觸發 | 內容 |
|---|---|---|
| `ci.yml` | push 到 `main`、pull request | ruff、mypy、pytest；另一個 job 跑瀏覽器測試 |
| `hourly.yml` | 每小時第 23 分與第 53 分、`workflow_dispatch` | KEV、推播、CVE delta、部署網站 |
| `daily.yml` | 每天 UTC 22:17，備援 UTC 03:47；`workflow_dispatch` | CVE delta、EPSS、翻譯、每日摘要、部署網站。手動執行時可填 `backfill_days`，重新讀取今天以前幾個 UTC 日的 delta（1 到 90） |

- 只在 `main` 執行；從其他分支手動執行時整個 job 略過。
- checkout 取分支最新的 commit，重跑或排隊的執行也看得到先前已 push 的狀態。
- 上傳的網站檔案名稱帶有第幾次執行，例如 `github-pages-2`，`deploy` 依名稱取用。同一次執行裡有兩個同名的檔案時，[deploy-pages 會失敗](https://github.com/actions/deploy-pages/blob/368f82528645a54fb793d4d04e342629a3f51346/src/internal/api-client.js)；「Re-run failed jobs」重跑上傳的 job 時就會多一個。
- 相依套件用 `uv sync --locked --no-dev --no-install-project` 安裝，不建置 starfault 本身；以 `PYTHONPATH=src` 執行 `uv run --no-sync python -m starfault`。
- uv 版本固定在三個 workflow 的 `version`（共五處），`tests/test_workflows.py` 檢查各處相同。setup-uv 用自己內建的 checksum 驗證下載的 uv，並設 `require-checksums: true`：版本不在固定 SHA 的 setup-uv 內建清單時，步驟直接失敗。Dependabot 只更新 `uses:`，不會更新 `version`，升級 uv 時手動修改。
- hourly 與 daily 關閉 setup-uv 的快取：快取的 key 與 CI 相同，但不含 `dev` 群組。
- hourly 與 daily 共用 concurrency group `state`，同時只有一個執行在改狀態檔。設 `queue: max`：預設只保留一個排隊中的執行，更晚的會取代它（[官方文件](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency)）。
- 各步驟的逾時加總不超過 job 的逾時：hourly 30 分對 40 分，daily 70 分對 80 分。翻譯每則間隔 `request_interval_seconds`（4 秒），200 則約需 15～20 分，所以翻譯步驟的逾時是 25 分。
- 步驟逾時時，runner 只對步驟的 shell 送訊號（[ProcessInvoker.cs](https://github.com/actions/runner/blob/main/src/Runner.Sdk/ProcessInvoker.cs)）。有逾時的步驟用 `exec uv run …` 執行，訊號才會送到程式；否則程式留在背景，和後面的步驟同時改狀態檔。
- 程式來不及結束而在 commit 之後才寫完檔案時，commit 步驟的 `git pull --rebase --autostash` 讓這些變動不進這次的 commit，也不擋住 push。
- `backfill_days` 不是 `0` 時一律交給 `starfault cve --backfill-days` 檢查，不合法的值讓步驟失敗。
- 資料來源或推播失敗時，後續步驟照常執行，job 最後標為失敗並發送 Telegram 失敗通知。例外：`kev` 失敗時略過 KEV 推播；`cve` 在套用途中停止時 `epss` 不比對；`cve` 失敗時略過每日摘要，因為技術棧段落要用完整的每日紀錄，摘要隔天補發。通知依 `site.locale` 選用繁中或英文；讀不到設定時用繁中。失敗通知用與 `cli.thread_id` 相同的規則決定是否帶 `message_thread_id`，不合法的值照帶，由 Telegram 拒絕。
- `deploy` job 在網站產生並上傳後執行；資料來源失敗時網站照常部署，停更提醒顯示在網站上。
- GitHub Actions 的排程在負載高時會延後，負載夠高時會丟棄部分執行（[官方文件](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)）。實際執行間隔常達數小時，KEV 推播會跟著延後，網站的停更門檻也因此設為 12 小時；daily 被丟棄時，每日摘要延到隔天。
- 要準時執行時，由外部 cron 呼叫 [`workflow_dispatch`](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event)，GitHub 的排程留作備援。沒有外部 cron 時，只靠 GitHub 的排程也完整運作。
  - hourly 一小時觸發一次就夠，排在第 45 分之後：cvelistV5 每小時的 release 在該小時第 19 到 44 分之間發布（2026-12-26 查最近 96 個）。
  - daily 排在 EPSS 更新（UTC 13 點半左右）與 `site.timezone` 換日之後，每日摘要才涵蓋完整的前一天。
  - 外部 cron 觸發後，延遲的 GitHub 排程仍會再執行。已推播的 KEV 與已發過的每日摘要不重發，已有的譯文不重翻；網站會再部署一次。daily 晚到的執行還能補讀 end_of_day delta。
- 第三方 action 一律固定到 commit SHA；runner 固定為 `ubuntu-26.04`。
- `GITHUB_TOKEN` 權限：主要 job 為 `contents: write`，`deploy` job 為 `pages: write`、`id-token: write`。

## 測試規則

- 測試不連網路。HTTP 一律用 `httpx.MockTransport` 模擬；`tests/fakes.py` 的 `FakeSources` 模擬三個資料來源與 Telegram。
- 測試的設定用 `tests/fixtures/config.toml`，不依賴 repo 的 `config.toml` 的值：fork 改了設定，測試照樣通過。`tests/test_config.py` 檢查 repo 的設定讀得進來，兩份的鍵相同。
- 解析測試用 `tests/fixtures/` 的真實資料節錄：KEV 6 筆、EPSS 17 筆、cvelistV5 紀錄 13 筆（v4.0 與 v3.1 並存、只有 CISA ADP 分數、v3.0、沒有分數、REJECTED、git 版本、CPE 2.2 與 2.3）。
- 技術棧測試只用虛構的清單與產品（`tests/fixtures/watchlist.toml`），涵蓋四個產品的命中、同名排除、多種寫法與完整詞比對。
- 每個門檻判斷都要有邊界值測試。
- 瀏覽器測試放在 `tests/e2e/`，標記為 `e2e`，預設的 `pytest` 不執行。
  - 流程：`fixture_data.py` 寫入狀態檔，執行 `starfault site` 產生 zh-TW 與 en 兩個網站，在本機起 HTTP server，再用 Playwright 開啟。
  - 每個測試結束時檢查：沒有 JS 錯誤、沒有失敗的請求、沒有連到本機以外的網址。
  - 用 Playwright 的等待條件，不用固定秒數的等待。
- token 只從環境變數讀取：`TELEGRAM_BOT_TOKEN`、`TELEGRAM_CHAT_ID`、`GEMINI_API_KEY`、`ANTHROPIC_API_KEY`。錯誤訊息與 log 不得輸出 token。
- `TELEGRAM_THREAD_ID` 也從環境變數讀取，在 workflow 裡取自 repository variable。它不是祕密，可以寫進 log。
