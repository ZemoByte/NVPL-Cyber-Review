# Dəyişikliklər jurnalı

## 0. Son formatlaşdırma keçidi

- §8.3 əmrlər bloku verilən dəqiq çoxsətirli forma ilə əvəz olundu.
- Kod blokları yoxlanıldı: string daxilində səhv boşluq, `\n`, `. ` və route ətrafında səhv boşluq yoxdur.
- `J SON`, `rej imində`, `A rgon2id`, `Sı ra`, `w rong`, `crypto. random`, `user. role`, `)r;es.json` kimi render xətaları PDF-də tapılmadı.
- Bütün evidence yolları bir token kimi monospace sütunda saxlanıldı.
- §2 `İcazə`, §6.1 P3 və §8.1 18-ci sətir cədvəl daxilində saxlanıldı.
- Səhifə nömrələri alt mərkəzdədir, TOC sətir-sətir siyahıdır.
- `NVPL_Cyber_Report.docx` redaktə üçün yaradıldı.

Bu iterasiyada `NVPL_Cyber_Report.pdf` yenidən quruldu. Məqsəd render xətalarını, kod və yol səhvlərini, yanlış tərcümələri və süni görünən üslubu düzəltmək idi.

## 1. Render və şriftlər

- PDF fontu **DejaVu Serif** və **DejaVu Sans Mono** ilə yenidən quruldu. Hər iki font Unicode dəstəklidir.
- Şəkil alt yazıları italic Times New Roman əvəzinə **adi DejaVu Serif 10 pt** ilə verildi.
- `şif rə`, `istif adə`, `ref erens`, `sof t`, `inj ection`, `successf ully`, `səhif əsi` kimi söz parçalanmaları aradan qaldırıldı.
- `pdftotext` yoxlamasında bu sözlərin heç biri tapılmadı.
- `Şəkil 4` alt yazısında `You successfully solved a challenge: Login Admin` mətni tam və düzgün saxlanıldı.

## 2. Kod bütövlüyü

- Kod blokları Markdown escaping olmadan literal mətn kimi yazıldı.
- `\*`, `\|\|` və bənzər escape-lər silindi.
- `SELECT *`, `15 * 60 * 1000`, `250 * bucket.failures`, `now + 15 * 60 * 1000`, `!user || !ok`, `req.body.email || ''`, `buckets.get(key) ||` kimi ifadələr bərpa edildi.
- `app.post('/rest/user/login', ...)`, `keyPrefix: 'login_acct'`, `keyPrefix: 'login_ip'`, `res.set('Retry-After', '60')`, `startsWith('/api/')`, `toString('hex')`, `app.disable('x-powered-by')` kimi sətirlərdən səhv boşluqlar çıxarıldı.
- Kod şərhləri yenidən ingilis dilinə salındı. Azərbaycanca şərhlər yalnız koddan kənar mətndə qaldı.
- 4.1, 5.5 və 6.2 kodlarındakı texniki məntiq dəyişmədi: dummy hash, hesab üzrə limit, soft-lock gating, bir dəfə email, server-side CAPTCHA və `trust proxy` saxlanıldı.

## 3. Yollar və əmrlər

- `evidence/sqli_request_response.json`, `evidence/admin_token.txt`, `evidence/jwt_payload.json`, `evidence/rate_limit_output.txt`, `evidence/error_response.html` yolları bir token kimi, monospace şriftlə və geniş sütunda verildi.
- 8.1 və 8.2 cədvəllərində yol sütunları genişləndirildi, monospace ölçüsü kiçildildi. Yollar sətir ortasında parçalanmır.
- `GET /rest/user/1`, `POST /rest/user/login`, `POST /api/Users` yazılışlarında metod və yol arasında boşluq saxlanıldı.
- 8.3 bölməsində yeddi əmr tam bir sətirlik, copy-paste üçün yararlı formada verildi. Əmrlər bir səhifədə saxlanıldı.
  - `docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop:latest`
  - `curl -s -X POST http://localhost:3000/rest/user/login -H 'Content-Type: application/json' -d '{"email":"'"'"' OR 1=1--","password":"anything"}'`
  - `curl -s -X POST http://localhost:3000/rest/user/login -H 'Content-Type: application/json' -d '{"email":"admin@juice-sh.op","password":"admin123"}'`
  - `curl -s -X POST http://localhost:3000/api/Users -H 'Content-Type: application/json' -d '{"email":"admin@juice-sh.op","password":"Whatever123!","passwordRepeat":"Whatever123!","securityQuestion":{"id":1},"securityAnswer":"x"}'`
  - `curl -s http://localhost:3000/rest/user/1`
  - `docker rm -f juice-shop mitmproxy`
  - `docker run -d --name mitmproxy --network host mitmproxy/mitmproxy:latest mitmweb --web-host 0.0.0.0 --set web_password=nvpl`

## 4. Rəqəmlər və imla

- Minlik vergülləri silindi: `1000`, `3015`, `2601`, `2600–3000`, `600000`.
- CVSS balları və ölçülmüş vaxtlar ondalık nöqtə ilə saxlanıldı: `9.8`, `9.1`, `7.5`, `6.5`, `5.3`, `3.7`, `6.0`, `6.9`.
- `özünde` → `özündə`.
- `saltsız`, `hashləmək`, `hashlənməsi` kimi formalar səliqəyə salındı.

## 5. Tərcümə və terminologiya

- `sərtləşdirilmiş` → `gücləndirilmiş`.
- `referens tətbiq` → `nümunə tətbiq`.
- `təkrar istehsal` → `təkrarlama` və ya `yenidən yoxlama`.
- `sətir literatı` → `dırnaq içindəki sətir bağlanır`.
- `qanuni istifadəçi` → `real istifadəçi` və ya `hesab sahibi`.
- `Kəşfiyyat` → `Kəşf`.
- `Docker image (Docker obrazı)` → `Docker image`.
- `admin (inzibatçı)` → `admin`.
- `stack trace-ini (icra yığınının izini)` → `stack trace-i`.
- `token bucket (token qabı)` → `token bucket`.
- `mütərəqqi` → `artan`.
- `Limitlər ... açarlanır` → `Limitlər hesab və IP üzrə tətbiq olunur`.
- `özünəxidmət` → `istifadəçinin özü tərəfindən blokdan çıxarma`.
- `ixrac etməmək` → `kənara çıxarmaq`.
- `asılılıq yeniləmələri` → `asılı paketlərin yenilənməsi`.
- `ötürmə qabiliyyəti` → `cəhd sürəti`.
- `sakit dövrdən sonra` → `bir müddət cəhd olmayanda`.
- `oğurluq şübhəsi` → `hesabın ələ keçirilməsi şübhəsi`.
- `Baza URL` → `Əsas URL`.
- `davamlı saxlanılan` → `müntəzəm yenilənən`.
- `şifrə təxmini` → `şifrə təxmin etmə cəhdləri`.
- `onlayn şifrə təxmini` → `onlayn şifrə yoxlama hücumu`.
- `salt-sız` → `saltsız`.
- `nəzarətlər` → `tədbirlər`.
- `reqressiyaları tutur` → `reqressiyaları aşkarlayır`.
- `Asan admin ələ keçirilməsini` → `Admin hesabının asan ələ keçirilməsini`.

## 6. Uyğunluq

- `SQL injection` vahid formada saxlanıldı. `inyeksiya` sözü işlədilmədi.
- `Score Board` bütün mətnlərdə eyni böyük hərflərlə yazıldı. URL-lərdə olan `score-board` toxunulmadan qaldı.
- `Zəiflik #01` tipli yazılışlar `Zəiflik 1` və `1-ci zəiflik` ilə əvəz olundu. Mətndə `#` qalmadı.
- `+` və `/` birləşdiriciləri mətndə `və`, `və ya` ilə əvəz olundu. `MD5/SHA-1`, `Argon2id/bcrypt` kimi standart cütlüklər saxlanıldı.

## 7. Qlosslar və üslub

- İzahlar 9 ədədə endirildi: SQL injection, rate limiting, user enumeration, timing side-channel, soft lockout, progressive delay, credential stuffing, salt, hash.
- `email`, `admin`, `token`, `payload`, `stack trace`, `challenge`, `cookie`, `framework`, `ORM`, `CI`, `MFA`, `CSP`, `WAF`, `HttpOnly`, `JWT`, `Docker image`, `CAPTCHA` və s. üçün artıq mötərizəli izah verilmir.
- `salt (...) olmadan, yəni unsalted (salt-sız)`, `hard lock (qalıcı bloklama)`, `DUMMY_HASH (dummy hash — saxta hash)` kimi ikiqat izahlar silindi.
- Proza mətnində `;` və `—` kəskin azaldıldı. Qalan `—` yalnız Juice Shop-un dəqiq UI mətnindədir.
- Uzun cümlələr qısaldıldı, bir fikir bir cümlədə verildi.

## 8. Layout

- PDF 31 səhifədir.
- 18 şəkilin hamısı qorundu.
- Şəkillər 2 səhifəyə sığdırıldı, hər şəkil öz səhifəsində deyil. 16 və 17 yan-yana, 18 onların altındadır.
- TOC sətir-sətir siyahıdır.
- Cədvəllərdə `Sıra` sütunu əlavə edildi, `CVSS` sütunu genişləndirildi.
- Səhifə nömrələri yalnız alt mərkəzdədir. Brendli footer yoxdur.
- Boş səhifə yoxdur.

## 9. Dəyişməyənlər

- `screenshots/` və `evidence/` faylları bayt-bayt eynidir.
- CVSS vektorları və balları, `0192023a7bbd73250516f069df18b500` hash-i, 300 cəhd, 6.0 saniyə, 6.9 saniyə, ~3015/dəqiqə, ~2601/dəqiqə, URL-lər, portlar, HTTP kodları, başlıq adları, JWT claim adları və alət versiyaları dəyişmədi.
- Etika bölməsi və AI açıqlaması məzmunca saxlanıldı.
- `fixed_app/` kodunun məntiqi dəyişmədi. Bu iterasiyada yalnız onun README faylı yeniləndi.
