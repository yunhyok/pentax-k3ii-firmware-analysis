# K-3 II 펌웨어 1.12 검수 및 색 파이프라인 완성 기록 (2026-11-29)

## 1. 점검 범위
- 대상 바이너리: `fwdc230b.bin` (SHA-256 `a33485f351019960192891ef69ddc5d4904ef9e298671d9d9955679e4c901a9a`) → 복호화 이미지 `.private/decoded/decoded.bin` (16,838,656바이트, SHA-256 `1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc`).
- 기존 고정 검증 계약(`rebuild/tone_interpolate.c`, `tools/tone_provenance/*`, `analysis/tone-rebuild.json`, `verify_publication.py`가 고정하는 39개 JSON)은 수정 없이 그대로 유지했습니다.

## 2. 새로 추가·완성한 모듈 및 근거
1. `tools/k3ii_tuning_emulator.py` — Cortex-A9 Unicorn VM에서 K-3 II 초기화 데이터 복사(`0x288..0x2A0`), C++ 정적 생성자 4종(`0x02979714`, `0x02979864`, `0x0297AA9C`, `0x0297BCC0`, `0x024DE1F4`), 프로필 테이블 초기화(`0x024DBC14`, `0x024DABD8`), `0x024C2598`(`CC0`), `0x024C255C`(`YC`), `0x024DDAB8`(톤 곡선), `0x024DC910`(NEON 1,280점 확장)을 직접 실행합니다.
2. `tools/export_color_tables.py` → `analysis/k3ii-color-tables.json` — Custom Image 11종의 행렬·채도/색조 세트·감마 곡선군(5열 + Reversal 7곡선)·`CSY` 14비트 구간·`YCOF` 조색·DNG `ColorMatrix1/2` 표를 결정적 JSON으로 추출했습니다.
3. `tools/k3ii_color_engine.py` & `tools/check_color_engine.py` → `analysis/k3ii-color-engine-checks.json` — 단일 곡선 10개 모드(sRGB/AdobeRGB, 기본값·출고값·슬라이더 스윕·랜덤 조합) 및 Natural 전체 6,561종 톤 조합(총 8,361건)을 Unicorn 결과와 비교해 **불일치 0건**을 확인했습니다.
4. `tools/make_k3ii_profile.py` & `tests/test_color_engine.py` — 펌웨어 바이너리 없이 동작하는 `PENTAX K-3 II` Lightroom DCP 생성기 및 `unittest`(`-O` 모드 포함)를 추가했습니다.
5. `analysis/firmware-color-pipeline.html` — 한국어 분석 문서 및 SVG 흐름도를 추가하고 `site-map.json`, `analysis/guide-pipeline.html`, `index.html`, `README.md`, `analysis/hq-status.json`을 동기화했습니다.

## 3. 실행 및 CI 검증 구분
- **로컬 Windows 샌드박스 제약**: 기존 `verify_tone_*.py` 일부(5개 스크립트·12개 테스트)는 임시 파일 게시 시 `os.link()`를 사용하므로 Windows 샌드박스에서 `WinError 5`가 발생하며(`--compare` 수치 검증 자체는 통과), `test_release_tag.py`의 `bash` subprocess는 로컬 MSYS-bash 제한(`0xC0000022`)으로, `verify_tone_rebuild.py`는 외부 `Zig 0.17.1` 미설치로 로컬에서 건너뜁니다.
- **Ubuntu GitHub Actions (`checks.yml`, `release.yml`)**: Linux 환경에서는 전체 `unittest`와 `verify_publication.py`가 제약 없이 실행되어 최종 통과를 확인합니다.
- **신규 색 엔진 및 공개 경계 검증**: 로컬 `.venv`에서 `export_color_tables.py --compare`, `check_color_engine.py --decoded ... --full --compare`, `make_k3ii_profile.py --self-test`, `unittest tests.test_color_engine`(일반 및 `-O`), `verify_publication.py`를 모두 실행해 통과했습니다.
