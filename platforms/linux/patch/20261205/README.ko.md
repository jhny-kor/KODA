# KODA Suite 게이트웨이 보안 핫픽스 2026-12-05

이미 설치해 운영 중인 Docker 기반 KODA Suite에 적용하는 폐쇄망 반입본입니다. **로그인 없이 KODA API를 호출할 수 있는 인증 우회**를 막습니다.

- 바꾸는 것: 설치 경로의 `tracker/gateway/gateway.conf.template` 한 파일, 그리고 게이트웨이 컨테이너 재시작
- 바꾸지 않는 것: 이미지, DB, 업로드한 자료, 취약점 데이터, `.env`, KODA·Tracker 컨테이너

## 무엇이 문제였나

게이트웨이는 `/koda/ready`로 해석되는 요청에 "게이트웨이를 거쳤다"는 내부 표시를 붙여 KODA로 넘깁니다. 그런데 `/koda/api/v1/…;%2F..%2F…%2Fkoda%2Fready`처럼 꾸민 주소도 `/koda/ready`로 해석하면서, KODA에는 꾸민 주소를 그대로 넘겼습니다. 요청에 다른 사용자의 계정 ID를 적어 보내면 로그인 없이 그 사용자 권한으로 KODA API가 동작했습니다. 계정 ID는 점검 실행 조회 응답에 들어 있어 같은 프로젝트 구성원이 볼 수 있습니다.

핫픽스는 공개 경로 네 곳(`/koda/login`, `/koda/assets/`, `/koda/live`, `/koda/ready`)에서 요청에 실려 온 신원 정보를 지우고, `/koda/login`·`/koda/live`·`/koda/ready`는 항상 자기 주소만 KODA로 넘기게 합니다.

## 1. 반입과 사전 확인

`koda-suite-linux-hotfix-20261205.tar.gz`와 `.sha256` 파일을 서버의 같은 폴더에 둡니다. 설치 디렉터리를 소유하고 `sudo` 없이 Docker를 쓸 수 있는 계정(기존 패치와 같은 `user0`)으로 실행합니다. Python 3.8 이상이 필요하고, Suite가 실행 중이어야 합니다. `.sha256` 파일은 전송 중 손상만 잡아내므로, 체크섬 값은 반입 경로와 별도로(메신저·문서 등) 받은 값과 대조합니다.

```bash
archive=koda-suite-linux-hotfix-20261205.tar.gz
sha256sum -c "$archive.sha256" &&
  tar -xzf "$archive" &&
  cd koda-suite-linux-hotfix-20261205 &&
  PREFIX=/home/user0/koda-suite &&
  python3 ./apply.py --prefix "$PREFIX" --check
```

`--check`는 설정 파일과 실행 중인 서비스를 바꾸지 않습니다. 설정 파일에서 바뀔 줄을 보여 주고, 새 설정의 문법을 실행 중인 게이트웨이에 영향 없이 검사하고, 지금 우회 경로가 열려 있는지 알려 줍니다.

- `location = /koda/ready 를 찾을 수 없습니다` 또는 `자동 수정할 수 없습니다`로 멈추면 게이트웨이 설정이 예상한 형태가 아닙니다(운영 중 직접 고친 내용이 있는 경우). 적용하지 말고 출력 내용을 전달해 주세요.
- `주의: … 사용자 지정 location이 있습니다`가 나오면 운영 중 직접 추가한 경로가 내부 표시를 붙이고 있다는 뜻입니다. 핫픽스는 그 경로를 고치지 않습니다. 이 경우 `--apply`는 알려진 경로를 고친 뒤 오류로 끝나며, 추가한 경로는 따로 확인해야 합니다.

## 2. 적용

```bash
python3 ./apply.py --prefix "$PREFIX" --apply &&
  "$PREFIX/koda-suite" status --prefix "$PREFIX"
```

- 출력되는 **설정 복구 경로**를 기록해 둡니다.
- 게이트웨이만 재시작하므로 접속이 수십 초 끊깁니다. 그때 진행 중이던 업로드·내려받기는 끊어지니 대용량 업로드가 없는 시간에 실행합니다. 이미 시작된 KODA 점검과 Tracker 분석은 계속 진행됩니다.
- 마지막에 `우회 경로: 차단됨`이 나와야 합니다.
- `우회 차단을 확인하지 못했습니다`로 끝나면 설정은 적용된 상태입니다. 자동 확인은 `/koda/ready`가 정상(200)일 때만 되므로, `koda-suite status`로 서비스 상태를 확인하고 정상으로 돌린 뒤 `--check`를 다시 실행해 `차단됨`을 확인합니다.
- 게이트웨이가 새 설정으로 뜨지 못하면 보관한 설정으로 자동 복구하고 오류로 끝납니다.

## 3. 적용 후 확인

1. 운영 주소에서 Tracker와 `/koda/`에 로그인해 화면이 정상인지 봅니다.
2. 서버에서 아래 명령을 실행합니다. 주소와 포트는 운영 설정(`tracker/.env`의 `PUBLIC_HTTP_BIND`·`PUBLIC_HTTP_PORT`, 기본 `127.0.0.1`·`8088`)에 맞춥니다.

   ```bash
   curl -s --path-as-is 'http://127.0.0.1:8088/koda/api/v1/me;%2F..%2F..%2F..%2F..%2Fkoda%2Fready'; echo
   ```

   `{"status": "ready"}`가 나오면 차단된 것입니다. 정확히는 같은 주소의 `/koda/ready`를 호출한 결과와 같아야 합니다. 적용 전에는 KODA API의 응답(`{"code": "unauthorized", …}`)이 나옵니다.
3. `--apply`는 다시 실행해도 됩니다. 설정이 이미 고쳐져 있고 우회 경로가 막혀 있으면 `이미 적용되어 있습니다`로 끝나며 아무것도 재시작하지 않습니다.

## 4. 되돌리기

```bash
PATCH_BACKUP=/home/user0/koda-suite/backups/hotfix-20261205/실제-설정-복구-폴더
python3 ./apply.py --prefix "$PREFIX" --rollback "$PATCH_BACKUP"
```

이전 게이트웨이 설정을 복원하고 게이트웨이를 재시작합니다. **되돌리면 인증 우회 경로가 다시 열립니다.**

도구가 `복구한 설정으로도 게이트웨이가 올라오지 않았습니다`로 끝났다면 직접 복구합니다. `PATCH_BACKUP`을 도구가 출력한 **설정 복구 경로**로 지정한 다음, 보관한 파일을 제자리에 복사하고 Suite를 다시 시작합니다(이 경우 KODA 화면도 잠시 재시작됩니다).

```bash
cp "$PATCH_BACKUP/gateway.conf.template" "$PREFIX/tracker/gateway/gateway.conf.template" &&
  "$PREFIX/koda-suite" start --prefix "$PREFIX"
```

## 5. 다른 패치와의 관계

- 이 핫픽스는 치명적 등급인 인증 우회만 막습니다. 같은 점검에서 나온 나머지 수정(업로드 환경 범위, 접속자별 횟수 제한, LDAP 사용 시 가입 차단, KODA 포털 쪽 보강)은 이미지 교체가 필요해 다음 정기 패치에 들어갑니다.
- **이전에 받아 둔 전달물은 이 핫픽스를 조용히 되돌릴 수 있습니다.** 이전 전달물의 `koda-suite patch --group gateway`나 `koda-suite install`은 게이트웨이 설정을 자기 안의 (수정 전) 파일로 덮어씁니다. 경고 없이 인증 우회 경로가 다시 열립니다.
- 그래서 **다른 패치나 재설치를 한 뒤에는 항상** 이 폴더에서 `python3 ./apply.py --prefix "$PREFIX" --apply`를 다시 실행해 `우회 경로: 차단됨`을 확인합니다. 이 폴더를 서버에 보관해 두세요.
- 설치된 파일이 자기 계약과 같은지 먼저 검사하는 전달물(`preflight.py`가 들어 있는 것)은 핫픽스가 적용된 서버에서 `installed contract differs: gateway.conf.template`로 멈춥니다. 그 전달물을 꼭 적용해야 하면 4절로 되돌린 뒤 패치를 적용하고, 곧바로 핫픽스를 다시 적용합니다.
- 이후 새로 만드는 패치와 설치본은 수정된 게이트웨이를 포함해야 합니다. 2026-12-05 신규설치 반입본에는 이미 들어 있습니다.
- 운영 서버 앞에 별도 HTTPS 프록시가 있어도 이 핫픽스는 그대로 필요합니다.
