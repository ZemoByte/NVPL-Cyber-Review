# Raw evidence

All files here were produced against the local Juice Shop container
(`http://localhost:3000`) on 11 December 2026. They contain no real user data.

| File | What it proves |
|---|---|
| `sqli_request_response.json` | The exact `POST /rest/user/login` body used for the SQL injection and the HTTP 200 response summary. |
| `admin_token.txt` | The admin JWT issued by the SQL-injection login. Lab-only; the signing key and session are not valid outside this container. |
| `jwt_payload.json` | Decoded JWT header/payload, the embedded password hash and the `MD5("admin123")` match. |
| `rate_limit_output.txt` | Plain-text output of the 300-attempt rate-limit test (no throttling, no lockout, correct password still works). |
| `error_response.html` | Saved Express stack-trace page returned by `GET /rest/user/1`. |

## Notes

- The terminal screenshot in `screenshots/fig14_rate_limit.png` is from one run (6.0 s, ~3,015/min). The text
  file is from a second run (6.9 s, ~2,601/min). Both show the same result: 300 × HTTP 401, 0 × HTTP 429, no
  lockout. Timing varies with machine load.
- `admin_token.txt` is included only to make the JWT decoding reproducible. Treat it as a training credential.
- The proxy capture screenshots (`fig06` and `fig07`) show the same request/response through mitmproxy 12.3.1.

## Reproduce

See `../README.md` and Section 8.3 of the report.
