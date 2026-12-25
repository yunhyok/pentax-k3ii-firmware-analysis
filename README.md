# PENTAX K-3 II 펌웨어 1.12 분석

**[12월 13일 연구 결산과 미해결 과제](docs/review-20261213.md)** · 2026년 12월 14일 00시(KST) 신규 해석 종료

리코가 배포한 K-3 II 펌웨어 `fwdc230b.bin`의 난독화를 풀고 사진이 만들어져 저장되는 경로와 메뉴·AF·업데이트 코드를 추적한 연구 기록입니다.

**문서는 여기서 읽습니다 → [https://yunhyok.github.io/pentax-k3ii-firmware-analysis/](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/)**

<img src="assets/photos/pentax-k3ii.jpg" alt="PENTAX K-3 II" width="320">

<sub>사진: © Jörgens.Mi/Wikipedia, [CC BY-SA 3.0](https://creativecommons.org/licenses/by-sa/3.0/), [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:Pentax_K3-II_jm37903.jpg) (크기 축소). 자세한 출처는 [assets/photos/CREDITS.md](assets/photos/CREDITS.md).</sub>

> **먼저 알아 둘 점.** 모든 분석은 PC에서 했습니다. 수정한 펌웨어를 카메라에 설치하거나 실행한 적이 없습니다. 이 저장소에는 카메라에 넣을 수 있는 펌웨어가 없고 원본 펌웨어와 난독화를 푼 바이너리도 없습니다.

## 무엇을 알아냈나

세 기종(K-3 Mark III, K-3 II, Q7)을 같은 네 가지 질문으로 조사했습니다. K-3 II에서 온 지점은 다음과 같습니다.

| 질문 | 알아낸 것 | 아직 모르는 것 |
|---|---|---|
| 펌웨어를 고쳐서 다시 만들 수 있는가 | 난독화를 풀었다 다시 걸면 배포본과 바이트까지 같음. 톤 보간 함수를 C로 다시 짜서 원본 호출 코드와 대조 | 카메라가 수정본을 받아들이는지, 부팅하는지 |
| 카메라의 색은 어떻게 만들어지는가 | RAW·JPEG 처리와 SD 저장 요청을 구간별로 확인, Custom Image 11종 색 행렬·감마·CSY·조색 표 추출 및 순수 Python 엔진·DCP 생성(10개 단일 곡선 모드·8,361개 조합 불일치 0건) | [1.12 Natural 한 장면](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html)에서 Lightroom 평균 ΔE00 1.99를 측정했습니다. 다른 조건의 색차와 회로 내부 동작은 미확인 |
| AF 동작을 바꿀 수 있는가 | 렌즈 능력에 따른 구동 방식 분기, AF 요청 계산과 구동 준비 | 실제 모터 이동과 초점 정확도 |
| K-3 Mark III의 화면을 옮길 수 있는가 | 색공간·RAW 형식 메뉴의 선택·확정·취소와 설정 저장 요청 | 실제 버튼 입력에서 LCD까지 |

세 기종을 나란히 비교한 현황은 [세 기종 연구 본부](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/research-program.html)에 있습니다.

## 문서 안내

[Cross Processing 프리셋 1~3](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-processing)의 키·대비와 RGBY 감마 계산, NEON 확장 결과를 원본 ARM 코드와 대조했습니다. K-3 Mark III와 채널 변환 표 3개가 바이트 단위로 같았습니다.

[무작위 선택과 설정 복원](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-selection)도 추적했습니다. 시드를 결정하는 하위 바이트 256개를 전부 시험해 160가지 설정을 확인했고, 메모리에서 설정을 다시 읽는 1,024건을 검증했습니다.

[160종의 설정에서 RGBY 곡선이 123종만 나오는 이유](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-tone-groups)를 확인했습니다. Reversal Film에서는 키와 대비가 달라도 공통 감마가 같았습니다. 별도로 2,700개 조합을 만들어 채널 분리와 확장 결과를 원본 ARM 실행값과 대조했습니다.

[RGBY 곡선이 같을 때 색 행렬도 같은가](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-matrix-groups)를 공개 기록과 모델로 검토했습니다. 선택된 모드의 색 행렬 표를 쓴다고 가정하면, 같은 곡선을 갖는 설정 53쌍 가운데 33쌍은 두 색공간 모두에서 채도 조합과 무관하게 CC0가 다릅니다. 나머지 20쌍은 Reversal Film의 채도 고정 여부에 따라 달라집니다.

[같은 RGBY에서 색조와 조색이 구별되는 조건](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-yc-groups)을 공개 모델로 비교했습니다. 색조와 조색을 각각 조절하는 7쌍은 81가지 조합 중 색조가 중립이고 조색이 꺼진 경우에만 YC와 YCOF가 모두 같습니다. 모드 6에서 두 행렬의 입력에 관한 다섯 가설을 구분할 최소 입력 네 개도 찾았습니다. 실제 전달값은 [원본 실행](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-color-path)에서 확인했습니다.

[모드 6에서 CC0와 YC를 따로 비교할 때의 한계](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-mode6)를 검증했습니다. 한 행렬이 한 필드에만 의존하고 여러 값이 같은 행렬을 만들 수 있다면, 17개 입력 중 117만 다른 경우는 두 필드로 똑같이 설명됩니다. 공개 모델에서 RGBY 묶음을 넘어 비교하면 13개 입력으로 전체 17개와 같은 구별력을 얻습니다.

[모드 9의 초기 표를 유지하는지 구별할 조건](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-mode9)을 공개 모델로 검증했습니다. 무작위 입력 256개 중 211개에서 초기 표 유지와 선택된 모드의 표 사용은 서로 다른 표를 예측합니다. 같은 표를 쓰는 모드 0과 9는 행렬만으로 구별할 수 없습니다.

[세 행에 모두 제한값이 있을 때도 CC0를 구별할 수 있는가](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-cc0-limits)를 16비트 배율 전체에서 검증했습니다. 공개 모델의 배율 9~743에서는 표·채도 인덱스·색공간·배율을 모두 구별할 수 있습니다. 744와 745에서 같은 표의 출력이 겹치지만, 초기 표를 썼는지는 5~3,557에서 구별할 수 있습니다.

[공통 배율과 색공간을 몰라도 두 가설을 가르는 입력 34와 158](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-cc0-pairs)을 찾았습니다. 공개 모델에서 두 입력의 RGBY는 같습니다. 두 입력이 같은 양수 배율과 색공간을 쓴다면 두 CC0를 함께 보고 초기 표를 유지했는지 선택된 모드의 표를 썼는지 구별할 수 있습니다. 실제 전달값은 [원본 실행](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-color-path)에서 확인했습니다.

[두 입력의 배율 차이가 어느 정도까지 허용되는가](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-cc0-drift)도 검증했습니다. 각 가설에서 색공간을 유지하고 입력 34와 158의 양수 배율 차이가 2,585 이하면 구별됩니다. 2,586에서 첫 반례가 나옵니다. 입력별 배율을 두 가설에 똑같이 적용하면 8,988까지 구별됩니다. 공개 모델에서 얻은 경계입니다.

[게인을 유지하고 배수 선택값을 바꾸는 경우](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-cc0-gain)도 비교했습니다. 입력 34와 158의 양수 배율과 가설별 공통 색공간을 가정하면, 두 입력의 배수 선택값을 알 때는 게인을 몰라도 구별됩니다. 게인만 알 때는 54,018~55,346에서 두 가설이 같은 CC0 쌍을 만들 수 있습니다. 실제 전달값은 [원본 실행](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-color-path)에서 확인했습니다.

[같은 RGBY 묶음의 입력 12와 92를 더한 결과](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-cc0-quartet), 공개 모델에서 34·158의 중복 관측 123쌍 모두에 네 입력까지 겹치는 예가 있었습니다. 양수 배율과 가설별 공통 게인·색공간을 가정하면, 34·158·92의 CC0와 34·92의 배수 선택값을 함께 알 때는 두 가설 중 많아야 하나가 남습니다.

[다른 RGBY 묶음까지 아홉 표를 모두 비교](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-cc0-all)했습니다. 공개 모델에서 가설별로 게인과 색공간을 유지해도, 양수 배율을 만드는 배수 선택값과 채도 인덱스를 입력마다 따로 허용하면 256개 입력 전체에서 두 가설의 CC0가 겹치는 반례가 있습니다. 모드별 표를 쓸 때 Reversal Film의 채도 인덱스가 중립으로 고정된다고 가정하면 입력 4·158만으로 구별됩니다. [원본 실행](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-color-path)에서는 고정되지 않았습니다.

[선택 뒤 색 행렬과 조색에 실제로 전달되는 표와 인덱스](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html#cross-color-path)를 원본 코드 실행으로 확인했습니다(결산 뒤인 12월 25일에 추가). 정지 화상 경로는 초기 표를 유지하지 않고 선택된 모드의 표를 씁니다. 무작위 입력 256개 중 211개가 `Desc[0]`이 아닌 표를 받았습니다. 채도와 색조 인덱스는 Reversal Film에서도 설정값 그대로였고, Bleach Bypass의 조색은 선택 함수가 쓰지 않는 다른 필드에서 읽습니다. 프리셋 1~3은 모두 Muted이고 채도 +4·0·+1과 조색 Cyan·Red·Yellow가 적용됩니다. 확인한 것은 매개변수이며 레지스터 기록과 픽셀, JPEG는 미확인입니다.

[바디 AF 요청값에서 방향과 보정값을 구별할 조건](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/af-input.html#request-ambiguity)을 공개 실행 기록 26건과 16비트 전수 모델로 검증했습니다. 방향 1·보정값 50과 방향 0·보정값 51은 다음 카운터가 무엇이든 같은 요청값을 만듭니다. 보정값을 고정하고 방향만 바꾸면 입력 65,536개 중 32,768개에서 요청값이 달라지지만, 구동 준비 호출 여부만 보면 준비 바이트가 0일 때와 1일 때 각각 2개 입력에서만 구별됩니다.

[렌즈 AF 요청값 513만으로 전송 오류를 알 수 있을까](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/af-control.html#response-reuse)를 공개 기록 17건과 모델로 검증했습니다. 이전 값 `0x0201`이 남아도 같은 값이 새로 들어와도 요청값은 513입니다. 다만 렌즈 경로를 고른 능력 응답이 버퍼 첫 바이트에 그대로 남고 다음 조회가 버퍼를 갱신하지 않으면 요청값은 0 또는 16,384~32,767로 제한됩니다.

[렌즈 구동 시험의 송신 버퍼와 다음 AF 요청](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/af-drive.html#shared-buffer)을 비교했습니다. 송신값 `03 45`를 그대로 읽으면 837, 최대 한 자리만 달라진다면 가능한 요청값은 384개입니다. 258과 513은 두 자리 모두 달라져야 나옵니다. 구동 시험에서 다섯 포인터가 한 객체를 가리켜 값의 출처는 구별되지 않았고, 송신 뒤 다음 조회까지의 호출 순서도 미확인입니다.

[둘째 저장 요청은 어느 JPEG 완료값을 담고 있을까](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/store-image-records.html#buffer-origin)를 공개 기록으로 대조했습니다. 둘째 요청의 길이 5,497은 둘째 용량 4,096보다 크지만, 이 시험에서 길이 검사를 거친 출력은 첫째 하나였습니다. 일반 배치와 첫 시도 통과를 가정하면 두 길이가 똑같이 1~4,096일 때는 둘째 주소까지 알아도 첫 목적지를 모르면 두 출처가 모두 가능합니다.

[SD 명령에서 원래 쓰기 길이를 알 수 있을까](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/storage-dma-analysis.html#storage-spans)를 공개 기록과 모델로 검증했습니다. 백엔드 B의 1,030바이트 쓰기와 같은 세 명령과 설명자 표를 만드는 길이는 모델에서 511개입니다. 합성 입력이 기존 섹터 값과 겹치는 두 쌍은 저장할 내용까지 같습니다. 기존 섹터를 서로 다른 두 값으로 채워 비교하면 이 조건에서 511개 모두 구별됩니다.

[메뉴에서 고른 값과 저장 요청의 관계](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/settings-storage.html#menu-save)를 알아보려고 메뉴 20건과 별도 저장 시험 11건을 대조했습니다. 설정 번호·초깃값·선택값이 같은 34쌍 중 10쌍은 메뉴가 RAM에 쓰지 않았는데도 저장 시험에 섹터 요청이 있습니다. 색공간 저장 시험 두 건은 준비 버퍼 해시·세대·반환값까지 같아도 목적지가 섹터 13과 22로 갈립니다.

[화면 전환 요청을 교체한 뒤의 추적 범위](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/ui-dispatch.html#handoff)를 공개 기록과 검증 코드로 대조했습니다. 기존 요청을 바꾼 동작 `0x0B`는 별도 복사 시험에 쓰였고 `0x2E`는 교체까지만 확인했습니다. 두 대기 레코드의 일곱 필드 중 네 개는 값이 같아 복사 결과만으로 출처를 구별할 수 없습니다.

[색공간과 RAW 형식의 글리프 준비 시험 17건](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/ui-resources.html#glyph-identity)을 대조했습니다. 길이가 같은 19쌍 중 13쌍은 결과 해시가 달랐습니다. RAW의 언어 인덱스 9에서는 세 문구가 모두 비어 있어 해시로도 소스 주소를 구별할 수 없습니다.

[색공간에서 선택한 도움말만 켜졌는지](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/color-ui.html#focus-evidence) 공개 시험 7건을 대조했습니다. 선택·역조회 뒤 0으로 확인한 값은 시험용 위젯의 상태입니다. 반대쪽 도움말은 읽지 않아 양쪽이 모두 1이어도 검사를 통과합니다. 세 메뉴의 조회 위치를 비교해 시험용 위젯에 대응할 원본 레코드의 후보도 계산했습니다.

[색공간 목록 요청과 알림이 설정 쓰기보다 먼저인지](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/color-ui.html#request-order) 대조했습니다. 선택 7건에서 확인한 목록 요청은 동작 처리보다 앞섭니다. 알림을 받을 때 현재값과 미러를 읽으면 값이 바뀐 3건에서 쓰기 전·사이·후를 구별할 수 있습니다. 같은 값을 쓴 3건에서는 누적 쓰기 횟수를 따로 기록해야 합니다.

[RAW 형식의 적용 대상과 조회 결과](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/ui-resources.html#raw-apply)를 대조했습니다. 다른 항목에 이벤트 6을 보낸 한 건에서 임시값은 DNG로 남았지만 RAW 조회 결과는 PEF였습니다. 화면의 캐시와 RAM의 현재값·미러는 12건 모두 일치해 어느 값을 읽는지는 미확인입니다.

[Pixel Shift 메뉴와 촬영 준비 기록](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/superresolution-lifecycle.html#menu-coverage)을 대조했습니다. On과 Off 양방향으로 시험한 적용 이벤트는 6뿐이고 두 방향의 뱅크가 달랐습니다. 주 사본과 미러를 다르게 둔 한 건에서는 명령의 하위 유형도 바뀌어, 작업 번호만으로 그 영향을 구분할 추가 시험을 설계했습니다.

[작업 11의 준비 함수 반환과 모듈 20의 완료 기록](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/superresolution-lifecycle.html#module20)을 대조했습니다. 마스크 `0x40`은 작업 0에서도 나왔습니다. 완료 시험은 마스크를 직접 넣어 같은 작업이 이어졌는지 확인할 수 없습니다. 합성 객체의 제어 필드와 다른 객체의 버퍼 슬롯이 겹치는 다섯 곳도 확인했습니다.

**새 조사:** [커스텀 이미지 11종 색 행렬·감마·DCP 생성](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-color-pipeline.html) 및 [RAW 노이즈 감소를 끌 수 있는가](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/raw-nr-feasibility.html)를 올렸습니다. 펌웨어 1.12의 `CC0`·`YC`·감마·`CSY`·조색 수치 표를 추출해 순수 Python 엔진(`tools/k3ii_color_engine.py`)과 독립 DCP 생성기(`tools/make_k3ii_profile.py`)를 구성하고 Unicorn 실행 결과와 8,361개 조합에서 0건 불일치를 확인했습니다.

주제마다 안내 문서가 있습니다. 안내 문서에서 전체 그림을 본 뒤 세부 문서로 들어가면 읽기 쉽습니다.

| 주제 | 안내 문서 |
|---|---|
| 시작하기 | [개요](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/) · [펌웨어 파일 구조와 복호화](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-structure.html) · [용어집](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/glossary.html) |
| 영상 처리와 저장 경로 | [영상 처리 경로 안내](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/guide-pipeline.html) |
| 촬영 준비와 보존 레코드 | [촬영 준비·보존 레코드 안내](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/guide-capture.html) |
| 재구축과 업데이트 | [재구축·업데이트 안내](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/guide-rebuild.html) |
| AF와 렌즈 제어 | [AF 안내](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/guide-af.html) |
| 메뉴와 UI | [메뉴·UI 안내](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/guide-ui.html) |

문서는 결과마다 얼마나 확실한지를 네 가지로 표시합니다: **확인**(원본 코드를 PC 에뮬레이터에서 실행해 관측), **정적 분석**(코드를 읽어서 판단), **모델**(실물 대신 넣은 값), **미확인**. 자세한 뜻은 [개요의 “검증 수준 읽는 법”](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/#levels)에 있습니다.

GitHub에서 HTML 파일을 열면 소스가 보입니다. 오프라인으로 읽으려면 저장소를 내려받아 `index.html`을 브라우저로 여세요.

## 직접 확인하기

펌웨어 없이, 공개된 문서·근거 파일·도구가 서로 맞는지 검사합니다. 검사에는 Python 3.12와 표준 라이브러리를 사용합니다.

`verify_publication.py`와 `tools/site_chrome.py`를 실행하려면 Git으로 복제한 저장소가 필요합니다. 릴리스 ZIP은 압축을 풀고 `index.html`을 브라우저에서 열어 읽을 수 있습니다.

```bash
python -m unittest discover -s tests -v
python verify_publication.py
```

리코 공식 사이트에서 받은 `fwdc230b.bin`이 있으면 난독화 해제부터 다시 해 볼 수 있습니다. 원본 코드 실행에는 `unicorn==2.1.4`가 필요합니다.

```bash
python inspect_firmware.py fwdc230b.bin --output-dir .private/decoded
python verify_findings.py .private/decoded/decoded.bin
```

주제별 검증기(`verify_*.py`)는 같은 이름의 근거 파일(`analysis/*.json`)과 짝을 이룹니다. 예를 들면 이렇습니다.

```bash
python verify_af_drive.py .private/decoded/decoded.bin --emulate --compare analysis/af-drive.json
```

각 문서의 “재현 방법” 절에 그 문서의 명령이 있습니다. 전체 명령은 아래에 접어 두었습니다.

<details>
<summary>검증 명령 전체 목록</summary>

```bash
python inspect_firmware.py fwdc230b.bin --output-dir .private/decoded
python verify_findings.py .private/decoded/decoded.bin
python verify_hardware.py .private/decoded/decoded.bin --compare analysis/hardware.json
python verify_raw_path.py .private/decoded/decoded.bin --compare analysis/raw-path.json
python verify_tone_path.py .private/decoded/decoded.bin --compare analysis/tone-path.json
python verify_tone_provenance.py .private/decoded/decoded.bin --compare analysis/tone-provenance.json --output .private/tone-provenance-replay.json
python verify_pipeline_flow.py .private/decoded/decoded.bin --compare analysis/pipeline-flow.json
python verify_selector_path.py .private/decoded/decoded.bin --emulate --compare analysis/selector-path.json
python verify_isp_paths.py .private/decoded/decoded.bin --compare analysis/isp-paths.json
python verify_isp_numeric.py .private/decoded/decoded.bin --compare analysis/isp-numeric.json
python verify_jpeg_buffers.py .private/decoded/decoded.bin --compare analysis/jpeg-buffers.json
python verify_menu_events.py .private/decoded/decoded.bin --emulate --compare analysis/menu-events.json
python verify_exif_output.py .private/decoded/decoded.bin --compare analysis/exif-output.json
python verify_filesystem_backend.py .private/decoded/decoded.bin --compare analysis/filesystem-backend.json
python verify_sd_controller.py .private/decoded/decoded.bin --emulate --compare analysis/sd-controller.json
python verify_alternate_buffers.py .private/decoded/decoded.bin --compare analysis/alternate-buffers.json
python verify_backend_b.py .private/decoded/decoded.bin --compare analysis/backend-b.json
python tools/check_storage_spans.py --compare analysis/storage-spans.json
python verify_cpp_handoff.py .private/decoded/decoded.bin --compare analysis/cpp-handoff.json
python verify_masked_scaler.py .private/decoded/decoded.bin --compare analysis/masked-scaler.json
python verify_mode_reachability.py .private/decoded/decoded.bin --compare analysis/mode-reachability.json
python verify_superresolution_menu.py .private/decoded/decoded.bin --emulate --compare analysis/superresolution-menu.json
python verify_buffer_history.py .private/decoded/decoded.bin --compare analysis/buffer-history.json
python verify_scaler_gate.py .private/decoded/decoded.bin --compare analysis/scaler-gate.json
python verify_repack.py fwdc230b.bin --compare analysis/repack.json
python verify_af_drive.py .private/decoded/decoded.bin --emulate --compare analysis/af-drive.json
python verify_af_control.py .private/decoded/decoded.bin --emulate --compare analysis/af-control.json
python verify_af_input.py .private/decoded/decoded.bin --compare analysis/af-input.json
python tools/check_af_request.py --compare analysis/af-request.json
python tools/check_af_response.py --compare analysis/af-response.json
python tools/check_af_buffer.py --compare analysis/af-buffer.json
python verify_installation.py .private/decoded/decoded.bin --emulate --compare analysis/installation.json
python verify_ui_resources.py .private/decoded/decoded.bin --compare analysis/ui-resources.json
python verify_color_ui.py .private/decoded/decoded.bin --compare analysis/color-ui.json
python verify_ui_dispatch.py .private/decoded/decoded.bin --compare analysis/ui-dispatch.json
python tools/check_ui_handoff.py --compare analysis/ui-handoff.json
python tools/check_ui_glyphs.py --compare analysis/ui-glyphs.json
python tools/check_ui_focus.py --compare analysis/ui-focus.json
python tools/check_ui_requests.py --compare analysis/ui-requests.json
python tools/check_raw_apply.py --compare analysis/raw-apply.json
python tools/check_pixel_shift.py --compare analysis/pixel-shift.json
python verify_settings_storage.py .private/decoded/decoded.bin --compare analysis/settings-storage.json
python tools/check_menu_save.py --compare analysis/menu-save.json
python verify_preserved_record.py .private/decoded/decoded.bin --compare analysis/preserved-record.json
python verify_pixel_records.py .private/decoded/decoded.bin --compare analysis/pixel-records.json
python verify_pixel_policy.py .private/decoded/decoded.bin --compare analysis/pixel-policy.json
python verify_capture_prepare.py .private/decoded/decoded.bin --compare analysis/capture-prepare.json
python verify_store_image_records.py .private/decoded/decoded.bin --compare analysis/store-image-records.json
python tools/check_buffer_origin.py --compare analysis/buffer-origin.json
python verify_preserved_sector20.py .private/decoded/decoded.bin --compare analysis/preserved-sector20.json
python verify_preserved_config.py .private/decoded/decoded.bin --compare analysis/preserved-config.json
python verify_preserved_dispatch.py .private/decoded/decoded.bin --compare analysis/preserved-dispatch.json
python verify_tone_rebuild.py .private/decoded/decoded.bin --zig <Zig-0.17.1-실행파일> --compare analysis/tone-rebuild.json
python -m unittest discover -s tests -v
python verify_publication.py
```

</details>

톤 함수 C 재컴파일에는 pyelftools와 Zig 0.17.1도 필요하며 설치와 빌드 옵션은 [톤 보간 함수 C 재구현](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/tone-rebuild.html#reproduce)에 적었습니다.

## 저장소 구성

| 경로 | 내용 |
|---|---|
| `index.html`, `glossary.html`, `analysis/*.html` | 분석 문서 |
| `analysis/*.json` | 측정 결과(근거 파일). `analysis/hq-status.json`은 연구 목표별 상태 기록 |
| `inspect_firmware.py`, `repack_firmware.py`, `verify_*.py` | 분석·검증 도구 |
| `rebuild/` | 직접 작성한 재구성 C 코드 |
| `tests/` | 단위 테스트 |
| `assets/`, `site-map.json`, `tools/site_chrome.py` | 문서 스타일, 문서 목록, 내비게이션 갱신 도구 |
| `docs/audit/` | 문서 검수 기록 (무엇을 확인했고 무엇을 고쳤는지, 판단이 필요한 항목) |
| `docs/releases/` | 릴리스 노트 |

문서를 추가하거나 순서를 바꿀 때는 `site-map.json`을 고친 뒤 `python tools/site_chrome.py`를 실행하면 모든 문서의 상단 메뉴와 이전·다음 링크가 갱신됩니다.

## 릴리스

[릴리스 목록](https://github.com/yunhyok/pentax-k3ii-firmware-analysis/releases)에서 문서와 도구를 묶은 ZIP과 SHA-256을 받을 수 있습니다. `docs/releases/<태그>.md`를 main에 병합하면 릴리스 워크플로가 검사를 돌린 뒤 릴리스를 만듭니다.

## 공개 범위와 라이선스

분석 도구는 [GPL-2.0](LICENSE)으로 배포합니다. 제조사 펌웨어에는 이 저장소의 라이선스가 적용되지 않습니다. 난독화 방식의 출처와 공개 범위는 [펌웨어 파일 구조와 복호화](https://yunhyok.github.io/pentax-k3ii-firmware-analysis/analysis/firmware-structure.html#sources)에 정리했습니다. 사진의 라이선스는 [assets/photos/CREDITS.md](assets/photos/CREDITS.md)에 따로 적었습니다.

## 관련 저장소

- [K-3 Mark III 펌웨어 분석](https://github.com/yunhyok/pentax-k3iii-firmware-analysis) — 세 기종 연구 본부와 Lightroom 색 프로파일 연구 포함
- [Q7 펌웨어 분석](https://github.com/yunhyok/pentax-q7-firmware-analysis)
