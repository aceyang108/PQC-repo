# PQC-repo：基於 UDP 協定之混合式後量子簽章緊急車輛優先通行認證系統

本研究計畫的實作。系統包含 CA、RSU、OBU 三端，以 ECQV 隱式憑證搭配 ML-DSA-44 混合式簽章，驗證緊急車輛的優先通行請求。

> 本 repo Fork 自 [MikanLord173/PQC-repo](https://github.com/MikanLord173/PQC-repo)，最新進度（含模擬）請見原始 repo 的 `sim` 分支。

# 團隊分工

| 成員 | 負責項目 |
|---|---|
| 楊文博（@aceyang108） | **架構與機制設計**：提出 VEGA-PQA 系統架構，設計 ECQV 隱式憑證與 ML-DSA-44 混合式簽章糾纏機制<br>**資安與防護邏輯**：規劃應用層分片、首片雜湊承諾（Early-Drop）與 XOR 修復，執行 ProVerif 形式化驗證及 33 項攻擊模擬<br>**文件**：國科會計畫申請書撰寫、數學推導與數據解讀 |
| 鄭凱譯（@MikanLord173） | **模擬平台**：建立 IEEE 802.11p 通道模型與蒙地卡羅實驗環境（`sim/`）<br>**效能評測**：實驗一至六的效能基準、端對端延遲、抗 DoS 攻擊與綠波廊道評測<br>**場景與程式**：SUMO 車聯網場景模擬，協同開發 UDP 封包收發與重組緩衝區 |

---

# 執行說明
終端機路徑請設在專案根目錄。<br>
若要執行模組，請使用 `python3 -m <模組名稱>`，例如：
```bash
python3 -m OBU.main
```

---

# 執行流程

## 1. 環境設定
在專案根目錄建立 `.env` 檔案（若無則使用預設值）：
```env
CA_IP="127.0.0.1"
CA_PORT=57217
RSU_IP="127.0.0.1"
RSU_PORT=5005
```

## 2. CA 伺服器端
1. 產生 CA 根金鑰對（放入 `CA/keys/`）：
   ```bash
   python3 -m CA.gen_keys
   ```
2. 啟動 CA 伺服器監聽：
   ```bash
   python3 -m CA.listen
   ```

## 3. RSU 路側單元端
1. 向 CA 索取並配置根公鑰（自動存入 `RSU/keys/`）：
   ```bash
   python3 -m RSU.setup
   ```
2. 啟動 RSU 接收端（監聽 5005 埠）：
   ```bash
   python3 -m RSU.main
   ```
3. 按 `Ctrl+C` 可終止程式。

## 4. OBU 緊急車輛端
1. 向 CA 請求憑證並初始化金鑰（命令列參數指定車輛 ID，預設 `AMB-217`）：
   ```bash
   python3 -m OBU.setup AMB-217
   ```
2. 向 RSU 持續發送優先通行封包（指定車輛 ID 與發送頻率，例如每 3 秒發送一次）：
   ```bash
   python3 -m OBU.main AMB-217 3
   ```
   可選參數：
   - `--mode none | dup | xor`：分片冗餘模式（預設 `dup`）
   - `--intersection <編號>`：目標路口編號（預設 `1`）

   例如：`python3 -m OBU.main AMB-217 3 --mode xor --intersection 1`
3. 按 `Ctrl+C` 可終止程式。

---

# 系統特色與進度

### 已完成項目
- [x] CA 與各節點間之金鑰初始化與憑證發放機制
- [x] 輕量化身分驗證與雙簽章機制
- [x] 兩段式號誌通行預熱與放行機制
- [x] 分片傳輸與抗丟包自癒機制
- [x] 快取機制與安全防護
- [x] 通訊協定標準化封裝

### 進行中 / 下一步目標
- [ ] 模擬環境搭建與效能測試評估
