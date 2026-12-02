# PQC-repo：基於 UDP 協定之混合式後量子簽章緊急車輛優先通行認證系統

國科會大專學生研究計畫（115-2813-C-110-120-E）的實作。系統包含 CA、RSU、OBU 三端，以 ECQV 隱式憑證搭配 ML-DSA-44 混合式簽章，驗證緊急車輛的優先通行請求。

> 本 repo Fork 自 [MikanLord173/PQC-repo](https://github.com/MikanLord173/PQC-repo)，最新進度（含模擬）請見原始 repo 的 `sim` 分支。

# 團隊分工

| 成員 | 負責項目 |
|---|---|
| 楊文博（@aceyang108） | **架構與機制設計**：提出 VEGA-PQA 系統架構，設計 ECQV 隱式憑證與 ML-DSA-44 混合式簽章糾纏機制<br>**資安與防護邏輯**：規劃應用層分片、首片雜湊承諾（Early-Drop）與 XOR 修復，執行 ProVerif 形式化驗證及 33 項攻擊模擬<br>**文件**：國科會計畫申請書撰寫、數學推導與數據解讀 |
| 鄭凱譯（@MikanLord173） | **模擬平台**：建立 IEEE 802.11p 通道模型與蒙地卡羅實驗環境（`sim/`）<br>**效能評測**：實驗一至六的效能基準、端對端延遲、抗 DoS 攻擊與綠波廊道評測<br>**場景與程式**：SUMO 車聯網場景模擬，協同開發 UDP 封包收發與重組緩衝區 |

# 執行
終端機路徑請設在 PQC-repo。<br>
若要執行 OBU/main.py，請輸入：<br>
```python -m OBU.main```<br>
以此類推。<br>

# 流程

## 初始化階段
1. 在專案根目錄 (PQC-repo/) 建立名為 ".env" 的檔案
2. 在 .env 設定參數：CA_IP, CA_PORT, RSU_IP, RSU_PORT
3. CA端執行CA.gen_keys，產生金鑰對
4. CA端執行 CA.listen，監聽來自 OBU 與 RSU 的請求。
5. RSU端設定好CA_IP後執行 RSU.setup，請求CA公鑰。
6. OBU端設定好CA_IP後執行 OBU.setup，命令列參數必須輸入車輛ID，請求憑證並產生金鑰對。

### .env 檔範例：
```
CA_IP = "127.0.0.1"
CA_PORT = 57217
RSU_IP = "192.168.1.174" 
RSU_PORT = 5005
```

## OBU端執行階段
1. 執行 OBU.main，命令列參數輸入車輛ID(必填)及發送頻率(可選，預設5秒)，向 RSU 持續發送封包。
2. 輸入 Ctrl+C 可終止程式。

## RSU端
1. 執行 RSU.setup，將CA的兩種公鑰放入 RSU/keys。
2. 設定 RSU.main 中的 RSU_IP, RSU_PORT。
3. 執行 RSU.main，接收封包切片。
4. 輸入 Ctrl+C 可終止程式。

# 注意事項
* OBU.signature 目前沒用到，請無視。

# 短期目標
* 讓CA產生OBU憑證的過程能夠遠端完成，不必綁在同一裝置。
    * CA可以安放在RSU端，或是其他第三方裝置。<br>
    * 已完成，待測試<br>

* OBU連線到一RSU時，記錄其IP, PORT。並且RSU端會將該OBU的公鑰存在本機。(完成)<br>
若OBU向已記錄的RSU發送封包，省略自己的公鑰，並將OBU公鑰長度的欄位都設為0。(完成)<br>
當RSU發現該欄位皆為0，便會嘗試讀取存在本機的OBU公鑰。(完成)<br>
每當OBU執行OBU.setup產生新金鑰時，清除RSU的記錄。(未完成，但已有覆蓋功能)<br>
