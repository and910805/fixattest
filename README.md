# FixAttest

**繁體中文** · [English](README.en.md)

**手上的發行檔，真的是修補聲明裡測過的那一份嗎？** FixAttest 會離線核對簽章與證據，確認修補聲明、建置紀錄和測試收據是否都指向這個檔案。

**1.0.0rc2 · 發布候選版，限非正式環境使用 · Linux x86-64 · Python 3.12 · Apache-2.0**

發行標籤可能沒變，檔案內容卻換了。原始碼測試可能早在成品產出前就已通過。即使簽章有效，紀錄也可能指向另一個建置結果。FixAttest 會比對檔案摘要、各筆紀錄的簽署者、測試涵蓋範圍，以及審查方事先核准的證據清單，協助你分辨這些情況。

本版僅供合成資料或自有軟體的一般品質保證（QA）使用。請只使用無害的測試資料。符合政策無法證明漏洞不存在，也無法保證簽署的內容屬實。

[快速入門](#快速入門) · [判讀結果](#判讀結果) · [證據格式](docs/CONTRACT.md) · [測試與持續整合](#測試與持續整合) · [安全回報](SECURITY.md)

> **版本提醒。** 這份雙語文件會影響原始碼封存檔及 wheel 的摘要。若要重現已發布的 RC2，請使用該版附件及其中的清單與鎖檔，切勿混用不同副本。
>
> [公開 RC2](https://github.com/and910805/fixattest/releases/tag/v1.0.0rc2) 的原版快速入門已在一部 Linux 主機通過。後續在 WSL2 Ubuntu 24.04 測試時，因缺少 pip 和 ensurepip，原版安裝未能完成。改用暫存虛擬環境和經摘要核對的鎖定版 pip 後，109 項回歸測試通過，並重現原版原始碼封存檔和 wheel。兩次驗收由同一操作者執行，WSL 未驗證隔離功能或整機斷網。

## 三種判定

| 情境 | 判定 | 原因 |
|---|---|---|
| 供應商聲明已修補，核准清單未列成品測試 | `DECLARED_FIXED` | 能確認修補聲明，但缺少適用的成品測試收據。 |
| 已簽署的測試收據對應手上的檔案、核准計畫，以及指定的聲明與建置紀錄 | `VERIFIED_UNDER_POLICY` | 在指定的審查時間，這份檔案通過政策要求的所有檢查。 |
| 發行標籤相同，檔案的 SHA-256 卻不同 | `INSUFFICIENT_EVIDENCE` | 不能把另一份成品的測試結果套用到這個檔案。 |

第一種情境假設其他條件都已符合。如果收據**原本列在清單上，現在卻找不到**，判定會是 `INSUFFICIENT_EVIDENCE`。前者應要求補做成品測試，後者應先找回缺少的紀錄。

## 快速入門

請透過獨立可信的管道核對封存檔的 SHA-256，再解壓到全新目錄。保留可執行權限和 LF 換行。以下指令都從這份 README 所在的原始碼根目錄執行。請使用一般使用者帳號，送審資料另存於原始碼目錄之外。

**環境需求**包含 Linux x86-64、glibc 2.34 以上、具備 `venv`、`ensurepip` 和 pip 的 CPython 3.12、GNU coreutils 與 POSIX 殼層。建立範例另需 Linux 的 memfd 封存功能和 `/proc/self/fd`。

### 1. 準備相依套件

原始碼包**不含 wheel**。若 `../wheelhouse` 已有核准的快取，可跳過下載。否則，請在與目標平台相符的可信主機執行以下連網步驟。完成後，將原始碼目錄與同層的 wheelhouse 一起移到離線主機。

```sh
python3 -IB -m pip --isolated --disable-pip-version-check download \
  --index-url https://pypi.org/simple --only-binary=:all: --no-deps \
  --require-hashes -r build.lock -r requirements.lock -d ../wheelhouse
```

### 2. 離線建置與安裝

```sh
sha256sum -c --quiet SOURCE.sha256
python3 -IB tools/check_dependencies.py ../wheelhouse
./bootstrap.sh ../wheelhouse
. .venv/bin/activate
fixattest --version
fixattest --help
```

預期版本為 `1.0.0rc2`。安裝腳本會核對九個外部 wheel，在 `.builder` 建立建置環境，把查驗工具建置兩次，再依 [application.lock](application.lock) 核對 wheel 摘要。工具會安裝在 `.venv`，安裝程序不會安裝送審成品。之後開啟新終端時，啟用既有環境即可。若安裝失敗，請先排除原因，再用全新解壓的副本重試。

### 3. 建立無害的自有範例

```sh
mkdir examples
python -B -m tools.make_example examples/current
./demo.sh
```

獨立的開發工具會從固定原始碼建置 **RowTotals**，這個小程式只做整數加總。工具先核對成品內容，再測試 `1 + 2`、`0` 和 `-7 + 0 + 2`，簽發聲明後再測一次。預期結果依序為 `3`、`0` 和 `-5`。工具只接受新的輸出目錄，不接受外部成品或指令。安裝好的查驗工具不會執行 RowTotals。

範例成品大小為 666 位元組，SHA-256 為 `a3f036213d016728e081348dd238d2843f5b4600990b3ce1e967e33bb0dbf979`。文字報告應包含以下內容。

```text
OWNED EXAMPLE ONLY. One producer controls all roles.
No independent time witness. Signers assert event times.
The provider could omit unfavorable records before inventory pinning.
Different keys do not prove independent custody or truthful execution.
Ordinary QA evidence only. No vulnerability or production assurance.
VERIFIED_UNDER_POLICY  POLICY_SATISFIED
```

### 4. 直接執行查驗指令

示範腳本會帶入範例自己的政策摘要與歷史審查時間。以下等效指令會輸出規範化的 JSON 報告，再執行五個受控情境。

```sh
fixattest verify --realm owned-example \
  --case examples/current/case --review examples/current/review \
  --policy-sha256 "$(cat examples/current/PIN)" \
  --as-of "$(cat examples/current/AS_OF)" --format json
python -B -m tests.scenarios
```

每個情境會查驗兩次。除了前述三種判定，也會看到 `INVENTORY_MEMBER_MISSING` 和 `WITNESS_MISSING`。只要結果符合預期，情境測試就會成功，這也包括應該拒絕的案例。範例自行提供的政策摘要僅供示範。

## 運作方式

```mermaid
flowchart TD
    P["審查方指定的政策摘要與 UTC 時間"] --> R["檢查政策與信任快照"]
    K["審查目錄中的政策與角色金鑰"] --> R
    F["不解包的發行檔"] --> H["串流計算 SHA-256 與位元組數"]
    R --> I["核對成品身分與事先固定的清單"]
    H --> I
    S["已簽署的聲明、建置紀錄、物料清單與測試收據"] --> I
    I --> V["驗證 DSSE 簽章與角色授權"]
    V --> C["檢查範圍、時間、收據關聯與結果"]
    C --> O["輸出判定、理由與證據摘要"]
```

查驗工具在第一個必要條件不符時就會停止。它使用 securesystemslib 和 cryptography 對原始資料位元組驗簽，僅對輸出套用 RFC 8785 規範化。紀錄中的識別碼只用來比對。查驗工具不會連線存取網址、解開成品或啟動測試。

## 查驗既有 QA 證據

審查方須先確認預期的發行成品、測試計畫、簽署權限、目前的撤銷資訊快照、證據清單及審查時間。請獨立取得核准的政策摘要。**切勿用送審方給的摘要取代它。** 請在可信、不可變的本機快照中分開存放以下兩個目錄。

| 目錄 | 所需檔案 | 用途 |
|---|---|---|
| `approved/` | `policy.json`、`trust.json` | 審查方指定的發行成品、範圍、依序執行的計畫、簽署紀錄清單、時效規則與角色金鑰 |
| `incoming/` | `artifact.bin` | 實際送審檔案的原始位元組，最大 256 MiB |
| `incoming/` | `claim.dsse.json`、`build.dsse.json`、`sbom.dsse.json` | 已簽署的 OpenVEX 聲明、SLSA 建置來源紀錄及 CycloneDX 應用程式中繼資料 |
| `incoming/` | 零至四份 `test-NN.dsse.json`，編號 01–04 | 已簽署的成品測試結果。清單所列紀錄必須全部到齊，送審的每筆紀錄也都必須列在清單上。 |

啟用已安裝的虛擬環境，切換到同時包含上述兩個目錄的可信快照根目錄。以下範本需要你有權使用的快照，以及審查方提供的兩個變數，分別為已核准的 SHA-256 與格式為 `YYYY-MM-DDThh:mm:ssZ` 的 UTC 時間。

```sh
fixattest verify --realm owned-local --case incoming --review approved \
  --policy-sha256 "${REVIEWER_POLICY_SHA256:?independent pin required}" \
  --as-of "${REVIEW_UTC:?review time required}" --format json
```

[欄位對照表](docs/STANDARDS.md)列出工具支援的 in-toto Statement v1 限定格式，涵蓋 OpenVEX、SLSA provenance v1、CycloneDX 1.6 JSON 和獨立的[成品測試收據](docs/CONTRACT.md)。收據將受測成品摘要與原始聲明、建置紀錄的資料內容摘要相互連結。軟體物料清單能識別主要應用程式，無法證明相依項目完整或測試涵蓋充分。

## 判讀結果

| 退出碼 | 結果 | 建議行動 |
|---:|---|---|
| 0 | `VERIFIED_UNDER_POLICY` | 採信前先確認適用範圍、簽署金鑰由誰掌管，以及仍有哪些限制。 |
| 10 | `DECLARED_FIXED` | 要求提供對應成品的已簽署測試收據，並重新審查證據清單。 |
| 20 | `INSUFFICIENT_EVIDENCE` | 查看理由和指定紀錄，解決差異後再審查。 |
| 64 | 指令用法錯誤 | 修正呼叫方式。此次未產生判定。 |
| 70 | 執行錯誤 | 捨棄全部輸出，檢查執行環境、輸入存取權和輸出串流。 |

用 `--format text` 閱讀摘要，或以 `--format json` 取得 `owned-report/1` 文件。先看 `status` 與 `primary_reason`，再依 `reason.slot`、`reason.layer` 和 `reason.pointer` 定位問題。`inputs` 和 `authenticated` 兩個陣列分別列出檔案摘要及已驗簽的資料內容摘要。即使簽章有效，紀錄內容仍可能不符合政策。請確認輸出完整，且退出碼與報告一致。若輸出遭截斷或程序遭訊號終止，請捨棄結果。

## 信任邊界與限制

- `owned-example` 的四把一次性金鑰都由同一個範例產生器控制。`owned-local` 須使用審查方控制的政策。工具未隨附正式環境的信任根。所有 JSON 報告中的 `production_eligible` 都是 `false`。
- 金鑰各不相同，仍可能由同一方保管。簽章可驗證聲明來源，是否如實執行及測試計畫是否恰當仍須另行審查。
- 審查時間可以選在過去。工具沒有獨立時間戳記、線上撤銷查詢或回滾偵測。若政策要求獨立時間見證，目前一律無法通過。
- 事先固定證據清單能發現之後刪除的紀錄，卻無法發現固定清單前已被省略的紀錄。
- 僅支援完全相符的 generic PURL 與三段式版本號。工具不推論版本範圍、發行版是否回移修補或元件是否安全。只測過原始碼不能代替測試發行檔。
- 審查方須提供穩定的唯讀儲存空間並控制掛載關係。只檢查路徑無法證明資料不可變，也無法排除同裝置的 bind mount。摘要和簽署者標籤可能足以辨識專案，請妥善保管報告。

## 測試與持續整合

完成快速入門後，保持 `.venv` 啟用，在原始碼根目錄執行本機回歸測試與可重現性檢查。

```sh
python -B -m unittest discover -v
.builder/bin/python -IB tools/build_wheel.py
python3 -IB tools/source_archive.py ../fixattest-rebuilt.tar.gz
```

請使用尚不存在的封存檔路徑。原始碼封裝工具只讀取[檔案清單](SOURCE.sha256)及其列出的檔案。以經測試的工具鏈重新封裝同一份審查過的原始碼，應能重現該封存檔。重新產生證據會改變金鑰與時間戳記。使用相同的固定輸入、政策摘要與審查時間重新查驗，則會得到完全相同的規範化 JSON。

選用的 Linux 隔離測試需要 Bubblewrap、libseccomp、採用 merged-usr 目錄配置的殼層環境，以及建立私人唯讀輸入掛載點的權限。

```sh
python -B -m tests.isolated
```

若使用私人 CI 執行器，請在乾淨工作目錄以可信快取重跑相同的離線步驟。無法執行的隔離檢查應標記為未驗證。專案未包含代管 CI 工作流程或自動發布功能。目前未完成獨立操作者重現、完整系統呼叫追蹤或真人可用性研究。

## 後續計畫

1. 在第二部由獨立操作者管理的主機重跑建置與離線檢查。
2. 使用[五人判讀練習](docs/USABILITY.md)評估報告是否易懂。
3. 在擴大保證範圍前，先評估獨立時間見證、撤銷資訊時效和紀錄完整性。

## 安全回報與授權

若要私下回報 FixAttest 本身的安全問題，請開啟 [and910805/fixattest](https://github.com/and910805/fixattest)，選擇 **Security → Advisories → Report a vulnerability**。GitHub 也可能將分頁標為 **Security and quality**。若找不到按鈕，請依 [SECURITY.md](SECURITY.md) 處理。切勿公開敏感細節，即使透過私密管道也不要提交私人資料、帳密或真實證據檔案。請只提供最小的合成範例。

FixAttest 的原創內容採用 [Apache License 2.0](LICENSE)。另請參閱 [NOTICE](NOTICE)、[授權範圍](LICENSING.md)、[第三方條款](THIRD_PARTY.md)、[SPDX 清單](dependencies.spdx.json)與[變更紀錄](CHANGELOG.md)。
