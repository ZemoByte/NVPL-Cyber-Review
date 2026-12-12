# NVPL-01: Login Security Review

**Tapşırıq:** NV ProjectLab, Kibertəhlükəsizlik qəbul tapşırığı (Junior)  
**Hədəf:** OWASP Juice Shop 20.5.0, rəsmi Docker image, lokal lab  
**Əhatə dairəsi:** `http://localhost:3000`. Giriş, qeydiyyat və JWT sessiya idarəetməsi.  
**Tarix:** 11 dekabr 2026

> **Qeyd:** Bütün testlər yalnız lokal, izolyasiya edilmiş Docker mühitində aparılıb. Heç bir production sistemi, real istifadəçi hesabı və ya üçüncü tərəf xidməti test edilməyib.

## Repozitoriyanın məzmunu

| Fayl və ya qovluq | Məzmun |
|---|---|
| `NVPL_Cyber_Report.pdf` | Yekun hesabat. Sadə Word üslubunda PDF. |
| `report_az.md` | Hesabatın Azərbaycanca mənbəyi. |
| `NVPL_Cyber_Report.docx` | Hesabatın redaktə edilə bilən Word variantı. |
| `screenshots/` | 18 hesabat şəkli. Tam ölçülü orijinallar `screenshots/originals/` qovluğundadır. |
| `evidence/` | Xam sorğu və cavab, JWT decode, rate-limit çıxışı və xəta səhifəsi. |
| `fixed_app/` | İşlək gücləndirilmiş nümunə giriş tətbiqi. Yalnız Python standart kitabxanası. |
| `CHANGELOG.md` | Bu iterasiyada edilən düzəlişlərin siyahısı. |

## Zəifliklərə ümumi baxış

| Sıra | Zəiflik | Risk | CVSS | OWASP Top 10 |
|---|---|---|---|---|
| 1 | `POST /rest/user/login` endpoint-ində SQL injection (`email`) | **Critical** | 9.8 | A03:2021 Injection |
| 2 | Zəif və default administrator giriş məlumatları (`admin123`) | **Critical** | 9.1 | A07:2021 Identification and Authentication Failures |
| 3 | Saltsız MD5 saxlanması və JWT-də şifrə hash-i | **High** | 7.5 | A02:2021 Cryptographic Failures |
| 4 | Brute-force qarşısı alınmır və rate limiting yoxdur | **Medium** | 6.5 | A07:2021 Identification and Authentication Failures |
| 5 | Qeydiyyat vasitəsilə user enumeration | **Medium** | 5.3 | A07:2021 Identification and Authentication Failures |
| 6 | Xəta səhifələri stack trace göstərir | **Low** | 3.7 | A05:2021 Security Misconfiguration |

Tam sübutlar, təkrarlama əmrləri, əsas səbəblər, düzəldilmiş kod və yoxlama siyahısı PDF hesabatdadır.

---

## Təhlil və Həll Yanaşması: Dəqiqədə 1000 cəhdi əngəlləmək (Real istifadəçini bloklamadan)

**Sual:** hücumçu bir hesaba qarşı dəqiqədə 1000 şifrə yoxlayırsa, şifrəni iki dəfə səhv yazan real istifadəçini bloklamadan bunun qarşısını necə alardınız?

### İlk düşüncəm və ondan niyə imtina etdim

Bu məsələni həll edərkən əvvəlcə 3 uğursuz cəhddən sonra hesabı tam bloklamağı (hard lockout) düşündüm. İlk baxışda bu, ən sadə həll kimi görünürdü. Qeyd etmək lazımdır ki, sadəlik burada yanıltıcıdır. Sonra bunun hücumçular tərəfindən DoS (Xidmətdən İmtina) hücumu kimi istifadə edilə biləcəyini anladım. Hücumçu rəqibinin hesabını qəsdən bloklaya bilər. Belə bir qoruma real istifadəçini qorumaq əvəzinə ona zərər verir. Ona görə də hard lockout fikrindən imtina etdim.

### Seçdiyim yanaşma

Bunun əvəzinə, mən tədrici gecikdirmə (progressive delay) və yumşaq məhdudiyyət (soft lockout) yanaşmasını tətbiq etdim. Məntiq belədir:

- İlk 2 səhv: heç bir məhdudiyyət yoxdur. Bu, normal yazı xətasıdır.
- 3–4 səhv: server tərəfdə 1–2 saniyəlik süni gecikmə əlavə olunur.
- 5 və daha çox səhv: CAPTCHA tələb olunur.
- 10 və daha çox səhv: 15–30 dəqiqəlik müvəqqəti bloklama və email ilə blokdan çıxarma link-i verilir.

Bundan əlavə, hər hesab və IP üçün token bucket qurdum. Kiçik burst icazəsi var, məsələn 5 cəhd. Sonra hər 20–30 saniyədə bir cəhd bərpa olunur. Qlobal per-IP limit də tətbiq edilir, məsələn dəqiqədə 20 cəhd. Bu yanaşma real istifadəçini cəzalandırmır, lakin avtomatlaşdırılmış skriptlərin sürətini effektiv şəkildə sıfıra endirir.

### Gözdən qaçan detal: paylanmış hücum

Maraqlı məqam ondan ibarətdir ki, yalnız `IP:email` açarı paylanmış hücumu dayandırmır. 1000 IP hər biri dəqiqədə bir cəhd etsə, hər açar üzrə limitin altında qalır. Ona görə ikinci, yalnız hesab üzrə sayğac lazımdır. Məsələn 15 dəqiqədə 30 uğursuz cəhd. Hesab limiti aşılanda hard block yox, server-side yoxlanan CAPTCHA tələb olunur. Beləliklə hesab sahibi yenə giriş edə bilir, hücumçu isə limiti DoS silahına çevirə bilmir.

### Niyə iki səhv yazan istifadəçi bloklanmır

İki uğursuz cəhd bütün hədlərin altındadır. Burst icazəsi normal səhvləri ödəyir. Limitlər hesab və IP üzrə tətbiq olunur. Ortaq ofis və ya NAT ünvanı tək başına hesabı bloklamır. Challenge və gecikmələr artan qaydadadır. Yalnız davamlı avtomatlaşdırma 429 və soft-lock mərhələsinə çatır. Bərpa istifadəçinin öz əlindədir: email unlock və trusted device. Yanlış müsbət hal belə dəstək olmadan bərpa olunur. Uğurlu giriş sayğacı sıfırlayır.

**Qısa cavab:** iki səhvdən sonra hesabı bloklamazdım. Kiçik hesab və IP token bucket-i, progressive delay, yalnız anormal davranışdan sonra CAPTCHA, davamlı sui-istifadə üçün email ilə açılan müvəqqəti soft lockout, sızmış şifrələr yoxlaması və adminlər üçün MFA birləşdirərdim. İki dəfə səhv yazan real istifadəçi bütün hədlərin altında qalır. Dəqiqədə 1000 cəhd edən hücumçu isə saniyələr içində rate limitə və challenge-ə çatır.

---

## Zəiflikləri təkrarlamaq

```bash
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop:latest
curl -s -X POST http://localhost:3000/rest/user/login -H 'Content-Type: application/json' -d '{"email":"'"'"' OR 1=1--","password":"anything"}'
curl -s -X POST http://localhost:3000/rest/user/login -H 'Content-Type: application/json' -d '{"email":"admin@juice-sh.op","password":"admin123"}'
curl -s -X POST http://localhost:3000/api/Users -H 'Content-Type: application/json' -d '{"email":"admin@juice-sh.op","password":"Whatever123!","passwordRepeat":"Whatever123!","securityQuestion":{"id":1},"securityAnswer":"x"}'
curl -s http://localhost:3000/rest/user/1
docker rm -f juice-shop mitmproxy
docker run -d --name mitmproxy --network host mitmproxy/mitmproxy:latest mitmweb --web-host 0.0.0.0 --set web_password=nvpl
```

## Təhlükəsizləşdirilmiş (Hardened) Nümunə Tətbiqin İşə Salınması

Bir sətirlik əmr:

```bash
cd fixed_app && python3 server.py
```

Sonra `http://127.0.0.1:3001` ünvanını açın. Demo giriş: `demo@example.com` / `CorrectHorseBattery9!`.

Tətbiq yalnız Python standart kitabxanasından istifadə edir. Parametrləşdirilmiş SQLite sorğuları, PBKDF2-HMAC-SHA256 (600000 iterasiya, 16 baytlıq təsadüfi salt, 32 baytlıq törəmə açar), hesab və IP üzrə soft rate limit, ümumi xətalar, təhlükəsizlik başlıqları və imzalanmış `HttpOnly` sessiya cookie-si var. Ətraflı izah `fixed_app/README.md` faylındadır.

## Qarşılaşılan Çətinliklər və Öyrənilənlər

Təkrarlama mərhələsində JWT tokeninin dekodlaşdırılması zamanı əvvəlcə payload hissəsindəki hash-in saltsız MD5 olduğunu nəzərdən qaçırdım. mitmproxy ilə sorğuları daha diqqətli incələyəndən sonra bu kriptoqrafik zəifliyi aşkar edə bildim. Bu, mənim üçün təhlükəsizlik təhlilində detalların nə qədər vacib olduğunu bir daha göstərdi.

## Nəticə

Bu tapşırıq çərçivəsində 6 fərqli zəiflik aşkar edildi, təkrarlandı və `fixed_app` qovluğunda təhlükəsiz kod nümunəsi ilə həll edildi. Ətraflı sübutlar və CVSS balları əlavə olunmuş PDF hesabatda qeyd olunub.

## Etika

Bu hesabat yalnız təhsil məqsədli lokal laboratoriya (OWASP Juice Shop) üçün hazırlanmışdır. Real sistemlərdə bu cür testlər yalnız yazılı icazə ilə və məsul açıqlama (Responsible Disclosure) prinsiplərinə uyğun aparılmalıdır.
