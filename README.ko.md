# Sysruna / gorigate

이중 평면 출처 기반 AI 에이전트 런타임 보안 및 비파괴 포렌식 격리 Rust 사이드카(`:8800`, ~195MB RSS 예산)입니다.

[English README](./README.md) · [`llms.txt`](./llms.txt) · [`llms-full.txt`](./llms-full.txt) · [서비스 매니페스트](./manifest/sysruna-service.json) · [쇼케이스](https://www.sysruna.com/oss/gorigate?lang=ko)

## 핵심 기능
- 5개 크레이트 Rust 사이드카(Fast Path `<=2ms` / Async Path 엄격 분리)
- OWASP ACS Fail-Closed `DENY` 및 MCP `2026-07-28` L7 헤더 게이트
- `L0 dry_run` 기본값, `checkpoint_only` 비파괴 격리 및 OCSF/OTel 이중 방출

## 빠른 시작
```bash
git clone https://github.com/Sysruna/gorigate.git
```

## 생태계 호환성 및 라이선스
- **독립 실행 우선**: 다른 모듈 없이 단독으로 설치·실행·검증할 수 있습니다.
- **공통 계약**: Draft 2020-12 JSON Schema(`v0.2.2` 바이트 잠금) 및 RFC 9457 Problem Details 준수.
- **MSA 오케스트레이션**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon) 뒤에 표준 HTTP/MCP 인터페이스로 연결됩니다.
- **라이선스 및 기여**: `Apache-2.0` (`git commit -s` DCO 1.1 서명 필수). 보안 제보: [`SECURITY.md`](./SECURITY.md) / `space@sysruna.com`.
