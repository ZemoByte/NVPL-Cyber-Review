# Login Security Review

Giriş sisteminin təhlükəsizlik analizi, risk qiymətləndirməsi və həll yolları

**Tarix:** 11 dekabr 2026

**Proqram:** NV ProjectLab, Kibertəhlükəsizlik qəbul tapşırığı (Junior)

**Hədəf:** OWASP Juice Shop 20.5.0, rəsmi Docker image, lokal lab

**Əhatə dairəsi:** `http://localhost:3000`. Giriş, qeydiyyat və JWT sessiya idarəetməsi.

Qeyd: Bütün testlər yalnız lokal, izolyasiya edilmiş Docker mühitində aparılıb. Testlər qəsdən zəif saxlanılan tətbiqə qarşı idi. Heç bir production sistemi, real istifadəçi hesabı və ya üçüncü tərəf xidməti test edilməyib. Hesabat müdafiə məqsədi daşıyır. Məqsəd zəifliyin necə tapıldığını, necə qiymətləndirildiyini və necə düzəldildiyini göstərməkdir.

<!-- pagebreak -->

## Mündəricat

1. Qısa xülasə

2. Əhatə dairəsi, mühit və metodika

3. Zəifliklərin xülasəsi

4. Ətraflı zəifliklər

    4.1 Zəiflik 1: Giriş formasında SQL injection

    4.2 Zəiflik 2: Zəif və default administrator giriş məlumatları

    4.3 Zəiflik 3: Saltsız MD5 saxlanması və JWT-də şifrə hash-i

    4.4 Zəiflik 4: Brute-force qarşısı alınmır və rate limiting yoxdur

    4.5 Zəiflik 5: Qeydiyyat vasitəsilə user enumeration

    4.6 Zəiflik 6: Xəta səhifələri stack trace göstərir

5. Təhlil və Həll Yanaşması: Dəqiqədə 1000 cəhdi əngəlləmək (Real istifadəçini bloklamadan)

6. Həll planı və gücləndirilmiş nümunə tətbiq

    6.4 Düzəldilmiş versiya işdə

7. Etika və hüquqi qeyd

8. Əlavə: sübut indeksi və yenidən yoxlama

<!-- pagebreak -->

## 1. Qısa xülasə

OWASP Juice Shop 20.5.0-ın autentifikasiya hissəsini lokal Docker laboratoriyasında yoxladım. Giriş və qeydiyyat endpoint-lərini, girişdən sonra verilən JWT-ni və tətbiqin xəta davranışını araşdırdım. Altı zəiflik təsdiqləndi. Onlardan ikisi Critical, biri High, ikisi Medium və biri Low səviyyəsindədir.

Ən ciddi problem `POST /rest/user/login` endpoint-indəki SQL injection-dır (SQL sorğusuna kod əlavə etmə). `email` dəyəri birbaşa SQL sorğusuna əlavə olunur. `' OR 1=1--` payload-u `WHERE` şərtini həmişə doğru edir. Sorğu ilk istifadəçini, yəni administratoru, qaytarır. Tətbiq şifrəni bilmədən etibarlı admin JWT-si verir. Eyni zəifliyi brauzerdə də gördüm. Bu sorğudan sonra hesab menyusunda `admin@juice-sh.op` görünür.

Administrator hesabı zəif və hamıya məlum şifrədən istifadə edir: `admin123`. Bu giriş məlumatları ilə normal giriş Juice Shop-un “Password Strength” challenge-ini həll edir və tam administrator girişi verir. Şifrə saltsız MD5 ilə saxlanılır. Giriş JWT-si isə həmin hash-i özündə daşıyır: `0192023a7bbd73250516f069df18b500`. Bu dəyər `MD5("admin123")` ilə tam üst-üstə düşür. Tokeni əldə edən şəxs hash-i oxuya bilər. Verilənlər bazası sızsa, hash demək olar ki, dərhal sındırıla bilər.

Giriş endpoint-ində rate limiting (sorğu tezliyinin məhdudlaşdırılması), bloklama, CAPTCHA və ya progressive delay (artan gecikmə) yoxdur. 300 səhv şifrə iki yoxlamada təxminən 6–7 saniyə ərzində göndərildi. Bu, təxminən 2600–3000 cəhd/dəqiqə deməkdir. Hamısı HTTP 401 qaytardı. Heç bir HTTP 429 cavabı verilmədi. Düzgün şifrə dərhal sonra yenə işlədi. Qeydiyyat isə email-in artıq mövcud olub-olmadığını göstərir. “Email must be unique” mesajı user enumeration (hesab mövcudluğunun aşkarlanması) imkanı verir. Yanlış ünvanlar isə tam Express stack trace-i, daxili fayl yollarını və framework versiyasını qaytarır.

**Qısa nəticə.** Giriş səhifəsi istifadəçilərə açılmaq üçün hazır deyil. SQL injection və default admin şifrəsi istifadəyə buraxılmadan əvvəl düzəldilməlidir. Sonrakı prioritetlər JWT-nin məzmunu, rate limiting və qeydiyyat cavablarıdır. 6-cı bölmədə həll planı və gücləndirilmiş nümunə tətbiq var. 5-ci bölmə brute-force sualına ətraflı cavab verir.

<!-- pagebreak -->

## 2. Əhatə dairəsi, mühit və metodika

| | |
|---|---|
| Hədəf tətbiq | OWASP Juice Shop 20.5.0 (rəsmi `bkimminich/juice-shop` image) |
| Əsas URL | `http://localhost:3000` |
| Konteyner mühiti | Linux (x86_64) üzərində Docker 29.10.1 |
| Sorğuları tutan proxy | mitmproxy 12.3.1, proxy `:8080`, veb interfeys `:8081` |
| Brauzer | Chromium 145 (Playwright 1.58), 1440×900 və 1600×1000 ölçüləri |
| Köməkçi alətlər | curl, Python 3.14, ImageMagick |
| Test tarixi | 11 dekabr 2026 |
| İcazə | Yalnız lokal lab. Tətbiq qəsdən zəif saxlanılıb. |

![Şəkil 1. Test mühiti. Juice Shop 20.5.0 və mitmproxy 12.3.1 lokal olaraq işləyir. Tətbiq HTTP 200 qaytarır və versiyanı 20.5.0 kimi göstərir.](screenshots/fig01_environment.png)

### Metodika

1. **Mühit.** Juice Shop və mitmproxy-ni Docker ilə işə saldım. Tətbiqin versiyasını və giriş səhifəsinin açıldığını yoxladım.

2. **Kəşf.** Giriş (`/#/login`), qeydiyyat (`/#/register`) və Score Board səhifələrini xəritələdim. `POST /rest/user/login` və `POST /api/Users` çağırışlarını tapdım.

3. **Test.** Sorğuları mitmproxy və brauzer vasitəsilə təkrar etdim. SQL metasimvollarını, default və zəif giriş məlumatlarını, sürətli şifrə yoxlamasını, təkrar qeydiyyatı və yanlış ünvanları sınadım.

4. **Risk.** Hər problemi CVSS 3.1 ilə qiymətləndirdim və OWASP Top 10 2021 ilə əlaqələndirdim. Real təsiri tətbiqin öz challenge və Score Board vəziyyəti ilə yoxladım.

5. **Həll.** Hər zəiflik üçün əsas səbəbi, düzəldilmiş kodu və yoxlama addımlarını yazdım. Sonda gücləndirilmiş nümunə giriş axını qurdum.

**Niyə Juice Shop?** Tapşırıq “öz giriş səhifəniz və ya DVWA / Juice Shop” seçimini verir. Juice Shop müntəzəm yenilənən, qəsdən zəif tətbiqdir. Daxili challenge izləyicisi payload-un həqiqətən hədəfə çatdığını təsdiqləyir. Məsələn, “Login Admin” və “Password Strength” Score Board-da yaşıl olur.

## 3. Zəifliklərin xülasəsi

| Sıra | Zəiflik | Yer | Risk | CVSS | OWASP Top 10 |
|---|---|---|---|---|---|
| 1 | SQL injection, autentifikasiyadan yan keçmə | `POST /rest/user/login` (`email`) | Critical | 9.8 | A03:2021 Injection |
| 2 | Zəif və default administrator giriş məlumatları | Admin hesabı `admin@juice-sh.op` | Critical | 9.1 | A07:2021 Identification and Authentication Failures |
| 3 | Saltsız MD5 saxlanması və JWT-də şifrə hash-i | JWT payload və istifadəçi cədvəli | High | 7.5 | A02:2021 Cryptographic Failures |
| 4 | Brute-force qarşısı alınmır və rate limiting yoxdur | `POST /rest/user/login` | Medium | 6.5 | A07:2021 Identification and Authentication Failures |
| 5 | Qeydiyyat vasitəsilə user enumeration | `POST /api/Users` | Medium | 5.3 | A07:2021 Identification and Authentication Failures |
| 6 | Xəta səhifələri stack trace göstərir | Yanlış ünvanlar, məsələn `GET /rest/user/1` | Low | 3.7 | A05:2021 Security Misconfiguration |

CVSS 3.1 baza vektorları hər zəifliyin daxilində verilib. Ballar baza ballarıdır. Konkret mühit üçün environmental qiymətləndirmə onları artıra və ya azalda bilər.

<!-- pagebreak -->

## 4. Ətraflı zəifliklər

Hər zəiflik eyni ardıcıllıqla verilir: yer, təsvir, sübut, təsir, əsas səbəb, həll yolu və yoxlama.

### 4.1 Zəiflik 1: Giriş formasında SQL injection

**Risk:** Critical (9.8)

| | |
|---|---|
| Yer | `POST /rest/user/login`, JSON sahəsi `email` |
| CVSS 3.1 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8 Critical** |
| OWASP | A03:2021, Injection |
| Sübut | Şəkil 2–8 və `evidence/sqli_request_response.json` |

**Təsvir**

Giriş handler-i SQL sorğusunu sətir birləşdirmə ilə qurur: `SELECT * FROM Users WHERE email = '<email>' AND password = '<hash>'`. İstifadəçinin yazdığı `email` dəyəri parametrləşdirilmir. `' OR 1=1--` göndəriləndə dırnaq içindəki sətir bağlanır və sorğunun qalan hissəsi şərhə çevrilir. `WHERE` şərti bütün sətirlər üçün doğru olur. Tətbiq ilk qaytarılan sətri, yəni administratoru, uğurlu giriş hesab edir və onun üçün token imzalayır. Şifrə yoxlanmır.

**Sübut**

1. Giriş səhifəsini açdım (Şəkil 2).

2. Email sahəsinə `' OR 1=1--`, şifrə sahəsinə istənilən dəyəri yazdım. Payload göndərilməzdən əvvəl görünür (Şəkil 3).

3. Göndərdim. Juice Shop “You successfully solved a challenge: Login Admin” mesajını göstərdi (Şəkil 4).

4. Hesab menyusunu açdım. Sessiya `admin@juice-sh.op` hesabına aiddir (Şəkil 5).

5. mitmproxy dəqiq sorğunu və admin tokeni olan HTTP 200 cavabını tutdu (Şəkil 6 və 7).

6. Score Board “Login Admin” challenge-inin həll olunduğunu göstərir (Şəkil 8).

![Şəkil 2. Giriş səhifəsi.](screenshots/fig02_login_page.png)

![Şəkil 3. Email sahəsinə yazılmış SQL injection payload-u: ' OR 1=1--.](screenshots/fig03_sqli_payload.png)

![Şəkil 4. Göndərişdən sonra Juice Shop "You successfully solved a challenge: Login Admin" mesajını göstərir. Heç bir şifrə istifadə edilmədi.](screenshots/fig04_sqli_success.png)

![Şəkil 5. Nəticədə alınan sessiya administratora aiddir. Hesab menyusunda admin@juice-sh.op görünür.](screenshots/fig05_sqli_admin_session.png)

![Şəkil 6. mitmproxy-də POST /rest/user/login sorğusu: {"email":"' OR 1=1--","password":"anything"}. Cavab statusu 200-dür.](screenshots/fig06_mitm_request.png)

![Şəkil 7. Cavabın gövdəsində autentifikasiya tokeni və "umail":"admin@juice-sh.op" var.](screenshots/fig07_mitm_response.png)

![Şəkil 8. Score Board "Login Admin" challenge-inin həll olunduğunu təsdiqləyir.](screenshots/fig08_scoreboard_login_admin.png)

**Təsir**

- Tam autentifikasiyadan yan keçmə. Giriş etməmiş hücumçu administrator olur.

- Admin səlahiyyətləri və admin roluna açıq olan bütün müştəri məlumatlarına çıxış.

- Eyni zəif nöqtə verilənlər bazasından məlumat oxumaq üçün də istifadə oluna bilər. Tətbiq yalnız girişdən yan keçməyə deyil, daha geniş SQL injection-a qarşı zəifdir.

- Qaytarılan JWT admin şifrə hash-ini daşıyır. Buna görə bu yan keçmə sındırıla bilən giriş məlumatını da sızdırır (3-cü zəiflik).

**Əsas səbəb**

```js
// Vulnerable: user input is concatenated into SQL
const query = `SELECT * FROM Users
               WHERE email = '${email}'
                 AND password = '${passwordHash}'`;
db.get(query, (err, user) => {
  if (user) {
    const token = jwt.sign({ data: user }, privateKey, { algorithm: 'RS256' });
    res.json({ authentication: { token, umail: user.email } });
  }
});
```

Sorğu sadələşdirilib. Real kodda `AND deletedAt IS NULL` şərti də var.

**Həll yolu**

```js
// created once at startup, with the same Argon2id parameters
const DUMMY_HASH = await argon2.hash(crypto.randomBytes(32).toString('hex'),
  { type: argon2.argon2id, memoryCost: 65536, timeCost: 3, parallelism: 1 });

const user = await db.get(
  'SELECT id, email, password_hash, role FROM Users WHERE email=?', [email]);
const ok = await argon2.verify(user ? user.password_hash : DUMMY_HASH, password);
if (!user || !ok) {
  return res.status(401).json({ error: 'Invalid email or password.' });
}

const token = jwt.sign(
  { sub: user.id, role: user.role },
  privateKey,
  { algorithm: 'RS256', expiresIn: '15m', jwtid: crypto.randomUUID() }
);
res.json({ token });
```

Burada `DUMMY_HASH` istifadə olunur. İstifadəçi tapılmayanda və şifrə səhv olduqda eyni Argon2id yoxlaması aparılır. Cavab vaxtı eyni olur. Buna görə giriş vaxtı ilə hesabın mövcudluğunu müəyyən etmək mümkün deyil. Bu, timing side-channel (cavab vaxtı fərqi ilə məlumat sızması) probleminin qarşısını alır.

**Əlavə tədbirlər.** ORM və ya sorğu qurucusundan ardıcıl istifadə edin. Tətbiqə minimum səlahiyyət prinsipi ilə verilənlər bazası istifadəçisi verin. `DROP` və `FILE` səlahiyyəti olmasın. Girişin uzunluğunu və formatını yoxlayın. Şübhəli SQL dəyərləri olan sorğuları monitorinq üçün loqa yazın. Parametrləşdirmə əsas həlldir. Giriş yoxlaması isə əlavə müdafiə qatıdır, onu əvəz etmir.

**Yoxlama**

Düzəlişdən sonra `' OR 1=1--` HTTP 401 qaytarmalı və sessiya yaratmamalıdır. Cavabın gövdəsində, brauzerdə və proxy-də token verilmədiyini yoxlayın. Payload-u CI dəstinə reqressiya testi kimi əlavə edin.

### 4.2 Zəiflik 2: Zəif və default administrator giriş məlumatları

**Risk:** Critical (9.1)

| | |
|---|---|
| Yer | Administrator hesabı: `admin@juice-sh.op` / `admin123` |
| CVSS 3.1 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` = **9.1 Critical** |
| OWASP | A07:2021, Identification and Authentication Failures |
| Sübut | Şəkil 9–11 |

**Təsvir**

Administrator hesabı qısa və çox yayılmış şifrədən istifadə edir: `admin123`. Bu, laboratoriya ilə birlikdə gələn default giriş məlumatıdır və hər şifrə siyahısında var. Tətbiq yayılmış şifrələri rədd etmir. İlk girişdə şifrənin dəyişdirilməsini tələb etmir. Administrator üçün ikinci faktor da tələb etmir.

**Sübut**

1. `admin@juice-sh.op` / `admin123` ilə normal giriş etdim.

2. Juice Shop “Password Strength — Log in with the administrator's user credentials without previously changing them or applying SQL Injection” mesajını göstərdi (Şəkil 9).

3. Hesab menyusu administrator sessiyasını təsdiqlədi (Şəkil 10).

4. Score Board “Password Strength” challenge-inin həll olunduğunu göstərdi (Şəkil 11).

![Şəkil 9. Zəif administrator şifrəsi ilə normal giriş Juice Shop-un "Password Strength" challenge-ini həll edir.](screenshots/fig09_weak_password_login.png)

![Şəkil 10. Nəticədə alınan sessiya administratora aiddir. Hesab menyusunda admin@juice-sh.op görünür.](screenshots/fig10_weak_password_admin_session.png)

![Şəkil 11. Score Board "Password Strength" challenge-inin həll olunduğunu təsdiqləyir.](screenshots/fig11_scoreboard_password_strength.png)

**Təsir**

- Texniki zəiflik olmadan tam administrator girişi. Default giriş məlumatını bilən və ya tapan hücumçu hesabı asanlıqla ələ keçirir.

- Müştəri məlumatlarına, sifarişlərə, admin funksiyalarına və digər istifadəçilərin məlumatlarını dəyişmək imkanına çıxış.

- Rate limiting olmadığı üçün (4-cü zəiflik) onlayn şifrə yoxlama hücumu praktik olur.

- Şifrənin təkrar istifadəsi riski var. Eyni şifrə başqa sistemlərdə də istifadə oluna bilər.

**Əsas səbəb**

Şifrə siyasəti yoxdur. Default giriş məlumatı tətbiqlə birlikdə verilir. İmtiyazlı hesablar üçün məcburi şifrə dəyişikliyi və MFA tələb olunmur.

**Həll yolu**

- Default administrator şifrəsi ilə tətbiq verməyin. Quraşdırma zamanı təsadüfi şifrə yaradın və ya ilk quraşdırmada şifrənin yaradılmasını tələb edin.

- Güclü şifrə siyasəti tətbiq edin. Minimum 12 simvol olsun. Yayılmış və sızmış şifrələri bloklayın. İstifadəçi adını, email-i və tətbiq adını bloklayın.

- İmtiyazlı hesablar üçün ilk girişdə şifrə dəyişikliyini tələb edin. Administratorlar üçün MFA tələb edin.

- Şifrələri Argon2id və ya yüksək cost ilə bcrypt ilə saxlayın. MD5 və SHA-1 istifadə etməyin.

```js
// Password policy + Argon2id hashing
const policy = {
  minLength: 12,
  blockCommon: true,      // check a breached-password service
  blockUserInfo: true     // no email local-part, app name, etc.
};

if (!passwordPolicy.ok(password, { email })) {
  return res.status(400).json({ error: 'Please choose a stronger password.' });
}

const passwordHash = await argon2.hash(password, {
  type: argon2.argon2id,
  memoryCost: 65536,      // 64 MiB
  timeCost: 3,
  parallelism: 1
});
```

**Yoxlama**

Düzəlişdən sonra `admin123` şifrə siyasəti tərəfindən rədd edilməlidir. Default hesab məlum şifrə ilə mövcud olmamalıdır. Admin girişi MFA tələb etməlidir. Password spraying testi etibarlı sessiya verməməlidir.

### 4.3 Zəiflik 3: Saltsız MD5 saxlanması və JWT-də şifrə hash-i

**Risk:** High (7.5)

| | |
|---|---|
| Yer | `POST /rest/user/login` tərəfindən qaytarılan JWT payload-u və istifadəçi cədvəlindəki şifrə sütunu |
| CVSS 3.1 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = **7.5 High** |
| OWASP | A02:2021, Cryptographic Failures |
| Sübut | Şəkil 7 və 12, `evidence/jwt_payload.json` |

**Təsvir**

Giriş sorğusu `SELECT *` istifadə edir. Bütün istifadəçi obyekti JWT-nin içinə qoyulur. Token istifadəçinin `password` sahəsini də daşıyır. Bu sahədə saltsız MD5 hash var. Administrator üçün payload-da bu dəyər görünür:

```json
"password": "0192023a7bbd73250516f069df18b500"
```

Bu dəyər `MD5("admin123")` ilə eynidir. Şifrəyə salt (şifrəyə əlavə olunan təsadüfi dəyər) əlavə edilmir. MD5 sürətli və saltsız olduğu üçün şifrə saxlanması üçün yararsızdır. Hash-i əldə edən hücumçu onu wordlist və ya rainbow table ilə tez sındıra bilər. Token brauzerin ehtiyac duymadığı başqa daxili sahələri də daşıyır. Məsələn `totpSecret`, `deluxeToken`, `createdAt` və `updatedAt`.

**Vektorun əsaslandırılması.** `PR:N/UI:N` burada 1-ci zəifliklə zəncirlənməni göstərir. Autentifikasiya olunmamış hücumçu SQL injection vasitəsilə admin JWT-ni əldə edir. Hash əlavə istismar olmadan oxunur (sübut: Şəkil 7 və 12). Təkbaşına ssenaridə, məsələn istifadəçi yalnız öz tokenini oxuyanda, təsir daha aşağı olardı. Buna görə real mühitdə environmental score fərqli ola bilər.

**Sübut**

1. Şəkil 7 SQL injection girişindən qaytarılan tokeni göstərir.

2. Şəkil 12 tokeni decode edir. Payload-da `id`, `email`, `role` və `password` var. Hesabat `MD5("admin123")` dəyərinin tokenin içindəki hash ilə üst-üstə düşdüyünü yoxlayır.

![Şəkil 12. Decode edilmiş JWT payload-u. Token admin şifrə hash-ini daşıyır və MD5("admin123") ilə üst-üstə düşür.](screenshots/fig12_jwt_md5.png)

**Təsir**

- Tokeni əldə edən hər hansı şəxs şifrə hash-ini əlavə istismar olmadan oxuya bilər.

- İstifadəçi bazası sızarsa, saltsız MD5 hash dəyərləri demək olar ki, dərhal sındırılır. Şifrənin təkrar istifadəsi digər hesabları da təhlükəyə salır.

- Tokenə daxili sahələrin əlavə edilməsi token oğurlanmasının təsir dairəsini böyüdür.

- Tokenlər `localStorage`-də saxlanılır. Ona görə istənilən XSS onları oxuya bilər. Hash-in açıq olması vəziyyəti daha da pisləşdirir.

**Əsas səbəb**

İki səhv birləşir. Birincisi, zəif hash alqoritmi MD5-dir. İkincisi, tokenə həddindən artıq məlumat yazılır: `SELECT *` və `jwt.sign({ data: user })`.

**Həll yolu**

- Şifrələri Argon2id və ya cost dəyəri 12-dən yüksək olan bcrypt ilə hashləyin. MD5 və SHA-1 istifadə etməyin. Salt istifadə edin.

- JWT-də yalnız minimal claim-lər saxlayın: `sub`, `role`, `iat`, `exp`, `jti`. Şifrə hash-ini və digər həssas sahələri əlavə etməyin.

- Tokeni `localStorage` əvəzinə `HttpOnly, Secure və SameSite=Strict` cookie-də saxlayın. Qısa müddət, məsələn 15 dəqiqə, və refresh-token rotation istifadə edin. Private key-i serverdə saxlayın.

- Token sızmış ola bilərsə, onu ləğv edin. Qısa müddət və `jti` denylist istifadə edin. Şifrə sıfırlamasını məcburi edin.

```js
// Minimal JWT: identity and authorisation only
const token = jwt.sign(
  { sub: user.id, role: user.role },
  privateKey,
  { algorithm: 'RS256', expiresIn: '15m', jwtid: crypto.randomUUID() }
);

res.cookie('session', token, {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  maxAge: 15 * 60 * 1000,
  path: '/'
});
```

**Yoxlama**

Yeni verilən tokeni decode edin. Yalnız gözlənilən claim-lər olmalıdır. `password` sahəsi və daxili istifadəçi obyekti olmamalıdır. Cookie-nin `HttpOnly` və `Secure` olduğunu yoxlayın. Hash-in cavabda heç bir yerdə görünmədiyini təsdiqləyin.

### 4.4 Zəiflik 4: Brute-force qarşısı alınmır və rate limiting yoxdur

**Risk:** Medium (6.5)

| | |
|---|---|
| Yer | `POST /rest/user/login` |
| CVSS 3.1 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` = **6.5 Medium** |
| OWASP | A07:2021, Identification and Authentication Failures |
| Sübut | Şəkil 14 və `evidence/rate_limit_output.txt` |

**Təsvir**

Brute-force qarşısı alınmır. Giriş endpoint-i limitsiz sayda şifrə yoxlama cəhdlərini qəbul edir. Hesab və IP üzrə rate limiting, CAPTCHA, progressive delay və bloklama yoxdur. Test `admin@juice-sh.op` hesabına qarşı 300 ardıcıl səhv şifrə göndərdi. Bu, 6.0 saniyə çəkdi və təxminən 3015 cəhd/dəqiqə deməkdir. İkinci yoxlama 6.9 saniyə, yəni təxminən 2601 cəhd/dəqiqə göstərdi. Dəqiq sürət maşından asılıdır. Hər iki yoxlama limitsiz idi. Hər cəhd HTTP 401 qaytardı. Sıfır HTTP 429 cavabı oldu. `Retry-After` və ya `X-RateLimit-*` başlığı verilmədi. Dərhal sonra düzgün şifrə yenə HTTP 200 qaytardı. Bu, hesabın bloklanmadığını göstərir.

![Şəkil 14. Rate limiting testi. 6.0 saniyədə 300 səhv şifrə (~3015/dəqiqə), 0 məhdudlaşdırma, bloklama yoxdur. Düzgün şifrə sonra da işləyir.](screenshots/fig14_rate_limit.png)

**Təsir**

- İstənilən hesaba, o cümlədən administratora qarşı onlayn şifrə yoxlama hücumu və credential stuffing (oğurlanmış şifrələrin kütləvi yoxlanması).

- `admin123` zəif şifrəsi ilə (2-ci zəiflik) hesab asanlıqla ələ keçirilir.

- Paylanmış hücumlar çoxlu IP arxasında gizlənə bilər. Hesab üzrə limit olmadıqda yavaş hücum da uğur qazanır.

- Endpoint səhv şifrələrə sürətli və eyni cavab verdiyi üçün avtomatlaşdırma asandır.

**Əsas səbəb**

Giriş marşrutunda rate limiting middleware-i və autentifikasiya anomaliyalarının monitorinqi yoxdur.

**Həll yolu**

- Hesab və IP üzrə token bucket və ya sliding window istifadə edin. Qlobal IP limiti də əlavə edin. Kiçik burst icazəsi verin ki, iki dəfə səhv yazan insan təsirlənməsin.

- Bir neçə uğursuz cəhddən sonra progressive delay və ya CAPTCHA əlavə edin. Limit aşıldıqda `Retry-After` ilə HTTP 429 qaytarın.

- Qalıcı hard lock əvəzinə 15–30 dəqiqəlik soft lockout (müvəqqəti bloklama) və email unlock link-i istifadə edin. İki uğursuz cəhddən sonra heç vaxt bloklamayın.

- Paylanmış hücum nümunələri üçün xəbərdarlıq qurun. Qeydiyyat və şifrə dəyişmə mərhələsində sızmış şifrələr siyahısını yoxlayın.

**Paylanmış hücum.** Yalnız `IP:email` açarı paylanmış hücumu dayandırmır. 1000 IP hər biri dəqiqədə bir cəhd etsə, hər açar üzrə limitin altında qalır. Buna görə ikinci, yalnız hesab üzrə sayğac lazımdır. Məsələn 15 dəqiqədə 30 uğursuz cəhd. Hesab limiti aşılanda hard block yox, server-side yoxlanan CAPTCHA və ya step-up tələb olunur. Beləliklə hesab sahibi yenə giriş edə bilir, hücumçu isə limiti DoS silahına çevirə bilmir. Çoxlu hesaba qarşı password spraying üçün qlobal per-IP limit də tətbiq edin. Məsələn dəqiqədə 20 cəhd.

```js
// Example: rate-limiter-flexible (Redis is recommended for multi-instance deployments)
const { RateLimiterRedis } = require('rate-limiter-flexible');

app.set('trust proxy', 1); // use when the app is behind a reverse proxy

const loginLimiter = new RateLimiterRedis({
  storeClient: redis,
  keyPrefix: 'login',
  points: 10,          // 10 attempts
  duration: 60,        // per 60 seconds
  blockDuration: 60    // then a short cool-down
});

const acctLimiter = new RateLimiterRedis({ storeClient: redis,
  keyPrefix: 'login_acct', points: 30, duration: 900 }); // per account, independent of IP
// if the account limit is exceeded: NO hard block, require server-verified CAPTCHA

app.post('/rest/user/login', async (req, res, next) => {
  const key = `${req.ip}:${String(req.body.email || '').toLowerCase()}`;
  try {
    await loginLimiter.consume(key);
    next();
  } catch (rej) {
    res.set('Retry-After', '60');
    return res.status(429).json({ error: 'Too many attempts. Please try again shortly.' });
  }
});
```

Reverse proxy arxasında `app.set('trust proxy', 1)` olmadan `req.ip` yanlış olur. Bütün müştərilər eyni limiter açarını paylaşır.

**Yoxlama**

300 sorğuluq testi təkrarlayın. Konfiqurasiya edilmiş həddən sonra endpoint `Retry-After` ilə HTTP 429 qaytarmalıdır. İki səhv şifrə yazan normal istifadəçiyə hələ də icazə verilməlidir. Düzgün şifrənin cool-down-dan sonra qəbul edildiyini yoxlayın. Hesab və IP açarı üzrə loqları izləyin.

### 4.5 Zəiflik 5: Qeydiyyat vasitəsilə user enumeration

**Risk:** Medium (5.3)

| | |
|---|---|
| Yer | `POST /api/Users`, qeydiyyat forması `/#/register` |
| CVSS 3.1 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` = **5.3 Medium** |
| OWASP | A07:2021, Identification and Authentication Failures |
| Sübut | Şəkil 13 |

**Təsvir**

Email artıq mövcud olduqda qeydiyyat endpoint-i fərqli cavab qaytarır: `{"message":"Validation error","errors":[{"field":"email","message":"email must be unique"}]}`. Cavab HTTP 400-dür. Yeni email qəbul edilir. İnterfeys eyni fərqi “Email must be unique” kimi göstərir. Hücumçu bu yolla ünvanları yoxlaya və etibarlı hesablar siyahısı yarada bilər.

![Şəkil 13. Mövcud ünvanla qeydiyyat "Email must be unique" xətasını göstərir. Yeni ünvan qəbul edilir.](screenshots/fig13_user_enumeration.png)

**Təsir**

- Hücumçular hansı email ünvanlarının hesabı olduğunu öyrənə bilər. Sonra onları phishing, credential stuffing və ya şifrə sıfırlama hücumu ilə hədəfə ala bilər.

- Məxfilik sızması var. Şəxsin xidmətdən istifadə etdiyi təsdiqlənir.

- Bu, rate limiting problemini də pisləşdirir. Hücumçu şifrə yoxlamasından əvvəl ünvanlar siyahısını yoxlaya bilir.

**Əsas səbəb**

Unikal constraint xətası birbaşa müştəriyə ötürülür. Cavab “mövcuddur” və “yaradıldı” arasında fərqlənir.

**Həll yolu**

- Email-in mövcud olub-olmamasından asılı olmayaraq həmişə eyni ümumi cavabı qaytarın. Məsələn: “If this email is available, you will receive a verification email.”

- Real nəticəni HTTP cavabında göstərməyin. Onu email ilə göndərin. Bu, təsdiq link-i və ya “address already in use” bildirişi ola bilər.

- Qeydiyyat və şifrə sıfırlama sorğularını da rate-limit edin. Cavab vaxtlarını oxşar saxlayın.

- Giriş cavabını da ümumi saxlayın. Juice Shop artıq belə edir: “Invalid email or password.”

```js
// Generic registration response: never reveal whether the email exists
app.post('/api/Users', async (req, res) => {
  const { email } = req.body;

  // Always answer the same way and send the real outcome by email.
  res.status(202).json({
    message: 'If this email is available, you will receive a verification email.'
  });

  // Background job: create the account or notify the existing owner.
  await registrationQueue.add({ email, requestIp: req.ip });
});
```

**Yoxlama**

Mövcud email və yeni email ilə qeydiyyatdan keçin. Hər ikisi eyni status, gövdə və təxmini cavab vaxtı qaytarmalıdır. Fərqin yalnız email qutusunda göründüyünü yoxlayın. Qeydiyyatın rate-limit olunduğunu təsdiqləyin.

### 4.6 Zəiflik 6: Xəta səhifələri stack trace göstərir

**Risk:** Low (3.7)

| | |
|---|---|
| Yer | Yanlış ünvanlar, məsələn `GET /rest/user/1` |
| CVSS 3.1 | `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` = **3.7 Low** |
| OWASP | A05:2021, Security Misconfiguration |
| Sübut | Şəkil 15 və `evidence/error_response.html` |

**Təsvir**

Yanlış və ya naməlum marşrut HTTP 500 səhifəsi qaytarır. Səhifənin başlığı “OWASP Juice Shop (Express ^4.22.1)”-dir. Ardınca tam stack trace gəlir. İz `/juice-shop/build/routes/angular.js`, `/juice-shop/build/routes/verify.js` və `/juice-shop/node_modules/express/lib/router/index.js` kimi mütləq yolları göstərir. Bu, information disclosure problemidir. Hücumçu framework-ü, versiyanı və daxili fayl strukturunu öyrənir. Bu məlumat məlum exploit-ləri seçməyə və tətbiqin quruluşunu anlamağa kömək edir.

![Şəkil 15. Yanlış marşrut tam Express stack trace-ini, daxili yolları və Express versiyasını qaytarır.](screenshots/fig15_error_stacktrace.png)

**Təsir**

- Framework və versiya açılır: Express ^4.22.1. Bu məlumat məlum zəifliklərlə müqayisə oluna bilər.

- Daxili qovluq strukturu və modul adları görünür. Sonrakı hücumlar asanlaşır.

- Digər xəta yollarında sorğu detalları və ya daha dərin stack frame-lərdən məlumat sıza bilər.

**Əsas səbəb**

Default Express xəta handler-i production rejimində aktivdir. Stack trace açıq şəkildə göstərilir. `X-Powered-By` başlığı da söndürülməyib.

**Həll yolu**

- Mərkəzi xəta handler-i əlavə edin. Detalları correlation ID ilə serverdə loqa yazsın. Müştəriyə ümumi mesaj qaytarsın.

- Production-da stack trace-i söndürün (`NODE_ENV=production`). `X-Powered-By` başlığını silin (`app.disable('x-powered-by')`).

- API marşrutları üçün JSON, brauzer marşrutları üçün ümumi HTML xəta səhifəsi qaytarın. Daxili yolları əks etdirməyin.

- Xəta səhifələrini normallaşdıran reverse proxy və ya WAF arxasında işlədin.

```js
app.disable('x-powered-by');

app.use((err, req, res, next) => {
  const requestId = crypto.randomUUID();
  logger.error({ requestId, err, path: req.path, ip: req.ip });

  if (req.path.startsWith('/rest/') || req.path.startsWith('/api/')) {
    return res.status(500).json({ error: 'Internal server error', requestId });
  }
  res.status(500).send('Something went wrong. Please try again later.');
});
```

**Yoxlama**

Production rejimində yanlış marşrut sorğusu göndərin. Cavab request ID olan ümumi mesaj olmalıdır. Stack trace, mütləq yol və framework versiyası olmamalıdır. Ətraflı xətanın yalnız server loqlarında olduğunu təsdiqləyin.

## 5. Təhlil və Həll Yanaşması: Dəqiqədə 1000 cəhdi əngəlləmək (Real istifadəçini bloklamadan)

**Sual.** Hücumçu bir hesaba qarşı dəqiqədə 1000 şifrə yoxlayırsa, şifrəni iki dəfə səhv yazan real istifadəçini bloklamadan bunun qarşısını necə alardınız?

### 5.1 İlk düşüncəm və ondan niyə imtina etdim

Bu məsələni həll edərkən əvvəlcə 3 uğursuz cəhddən sonra hesabı tam bloklamağı (hard lockout) düşündüm. İlk baxışda bu, ən sadə həll kimi görünürdü. Qeyd etmək lazımdır ki, sadəlik burada yanıltıcıdır. Sonra bunun hücumçular tərəfindən DoS (Xidmətdən İmtina) hücumu kimi istifadə edilə biləcəyini anladım. Hücumçu rəqibinin hesabını qəsdən bloklaya bilər. Belə bir qoruma real istifadəçini qorumaq əvəzinə ona zərər verir. Ona görə də hard lockout fikrindən imtina etdim.

### 5.2 Seçdiyim yanaşma

Bunun əvəzinə, mən tədrici gecikdirmə (progressive delay) və yumşaq məhdudiyyət (soft lockout) yanaşmasını tətbiq etdim. Məntiq belədir:

- İlk 2 səhv: heç bir məhdudiyyət yoxdur. Bu, normal yazı xətasıdır.
- 3–4 səhv: server tərəfdə 1–2 saniyəlik süni gecikmə əlavə olunur.
- 5 və daha çox səhv: CAPTCHA tələb olunur.
- 10 və daha çox səhv: 15–30 dəqiqəlik müvəqqəti bloklama və email ilə blokdan çıxarma link-i verilir.

Bundan əlavə, hər hesab və IP üçün token bucket qurdum. Kiçik burst icazəsi var, məsələn 5 cəhd. Sonra hər 20–30 saniyədə bir cəhd bərpa olunur. Qlobal per-IP limit də tətbiq edilir, məsələn dəqiqədə 20 cəhd. Bu yanaşma real istifadəçini cəzalandırmır, lakin avtomatlaşdırılmış skriptlərin sürətini effektiv şəkildə sıfıra endirir.

### 5.3 Gözdən qaçan detal: paylanmış hücum

Maraqlı məqam ondan ibarətdir ki, yalnız `IP:email` açarı paylanmış hücumu dayandırmır. 1000 IP hər biri dəqiqədə bir cəhd etsə, hər açar üzrə limitin altında qalır. Ona görə ikinci, yalnız hesab üzrə sayğac lazımdır. Məsələn 15 dəqiqədə 30 uğursuz cəhd. Hesab limiti aşılanda hard block yox, server-side yoxlanan CAPTCHA tələb olunur. Beləliklə hesab sahibi yenə giriş edə bilir, hücumçu isə limiti DoS silahına çevirə bilmir.

### 5.4 Niyə iki səhv yazan istifadəçi bloklanmır

İki uğursuz cəhd bütün hədlərin altındadır. Burst icazəsi normal səhvləri ödəyir. Limitlər hesab və IP üzrə tətbiq olunur. Ortaq ofis və ya NAT ünvanı tək başına hesabı bloklamır. Challenge və gecikmələr artan qaydadadır. Yalnız davamlı avtomatlaşdırma 429 və soft-lock mərhələsinə çatır. Bərpa istifadəçinin öz əlindədir: email unlock və trusted device. Yanlış müsbət hal belə dəstək olmadan bərpa olunur. Uğurlu giriş sayğacı sıfırlayır.

### 5.5 Nümunə tətbiq eskizi

```js
// Per-account + per-IP token bucket, progressive delay, CAPTCHA after anomalies
// in production: Redis
const buckets = new Map();

function loginPolicy(ip, email) {
  const key = `${ip}:${email.toLowerCase()}`;
  const now = Date.now();
  const b = buckets.get(key) || {
    tokens: 5, last: now, failures: 0,
    captchaRequired: false, lockedUntil: 0, mailSent: false
  };
  b.tokens = Math.min(5, b.tokens + (now - b.last) / 30000); // 1 token / 30 s
  b.last = now;
  buckets.set(key, b);
  return { key, bucket: b };
}

app.post('/rest/user/login', async (req, res) => {
  const { email, password, captchaToken } = req.body;
  const { key, bucket } = loginPolicy(req.ip, email);
  const now = Date.now();

  // Reset the state when the lock period has expired.
  if (bucket.lockedUntil && bucket.lockedUntil <= now) {
    bucket.lockedUntil = 0;
    bucket.mailSent = false;
    bucket.failures = 0;
  }

  // 1. Soft lock GATE: check before verifying the password.
  if (bucket.lockedUntil > now) {
    res.set('Retry-After', String(Math.ceil((bucket.lockedUntil - now) / 1000)));
    return res.status(429).json({ error: 'Too many attempts. Check your email to unlock.' });
  }

  // 2. Token bucket.
  if (bucket.tokens < 1) {
    res.set('Retry-After', '30');
    return res.status(429).json({ error: 'Too many attempts. Please wait and try again.' });
  }
  bucket.tokens -= 1;

  // 3. CAPTCHA is verified server-side; a response flag alone is not enough.
  if (bucket.captchaRequired && !(await verifyCaptcha(captchaToken))) {
    return res.status(401).json({ error: 'Invalid email or password.', captchaRequired: true });
  }

  // 4. Verification including the dummy-hash timing fix.
  const user = await verifyCredentials(email, password); // parameterised query + Argon2id
  if (!user) {
    bucket.failures += 1;
    if (bucket.failures >= 3) await sleep(Math.min(2000, 250 * bucket.failures));
    if (bucket.failures >= 5) bucket.captchaRequired = true;

    // 5. Soft lock after sustained abuse; email only once per lock period.
    if (bucket.failures >= 10 && !bucket.mailSent) {
      bucket.mailSent = true;
      bucket.lockedUntil = now + 15 * 60 * 1000;
      await sendUnlockEmail(email);
    }
    if (bucket.lockedUntil > now) {
      res.set('Retry-After', '900');
      return res.status(429).json({ error: 'Too many attempts. Check your email to unlock.' });
    }
    return res.status(401).json({ error: 'Invalid email or password.', captchaRequired: bucket.captchaRequired });
  }

  // 6. Successful login clears the state.
  bucket.failures = 0;
  bucket.captchaRequired = false;
  bucket.lockedUntil = 0;
  bucket.mailSent = false;
  await issueSession(res, user); // minimal JWT in an HttpOnly cookie
  res.json({ ok: true });
});
```

**Qısa cavab.** İki səhvdən sonra hesabı bloklamazdım. Kiçik hesab və IP token bucket-i, progressive delay, yalnız anormal davranışdan sonra CAPTCHA, davamlı sui-istifadə üçün email ilə açılan müvəqqəti soft lockout, sızmış şifrələr yoxlaması və adminlər üçün MFA birləşdirərdim. İki dəfə səhv yazan real istifadəçi bütün hədlərin altında qalır. Dəqiqədə 1000 cəhd edən hücumçu isə saniyələr içində rate limitə və challenge-ə çatır.

<!-- pagebreak -->

## 6. Həll planı və gücləndirilmiş nümunə tətbiq

### 6.1 Prioritetləşdirilmiş plan

| Prioritet | Fəaliyyət | Səbəb |
|---|---|---|
| P0 | Giriş SQL sorğusunu parametrləşdirilmiş sorğu ilə əvəz et. `' OR 1=1--` üçün reqressiya testi əlavə et. | Autentifikasiyadan yan keçməni (1-ci zəiflik) dərhal dayandırır. |
| P0 | Default admin şifrəsini sil. Güclü və unikal şifrə, administratorlar üçün MFA tələb et. | Admin hesabının asan ələ keçirilməsini (2-ci zəiflik) aradan qaldırır. |
| P1 | Argon2id və ya bcrypt-ə keç. Şifrə hash-ini və daxili sahələri JWT-dən çıxar. Qısa müddətli `HttpOnly` cookie istifadə et. | Token və ya verilənlər bazası sızsa belə giriş məlumatlarını qoruyur (3-cü zəiflik). |
| P1 | Hesab və IP üzrə rate limiting, progressive delay, anomaliyadan sonra CAPTCHA, email unlock ilə soft lockout əlavə et. | Onlayn şifrə yoxlama hücumunu və credential stuffing-i dayandırır (4-cü zəiflik, Bölmə 5). |
| P2 | Ümumi qeydiyyat cavabı qaytar. Real nəticəni email ilə göndər. Qeydiyyat və şifrə sıfırlama üçün rate limiting tətbiq et. | Hesab mövcudluğunun aşkarlanmasının qarşısını alır (5-ci zəiflik). |
| P2 | Mərkəzi xəta handler-i əlavə et. Stack trace və `X-Powered-By`-i söndür. Request ID qaytar. | Məlumat sızmasını aradan qaldırır (6-cı zəiflik). |
| P3 | Monitorinq və xəbərdarlıq, asılı paketlərin yenilənməsi, təhlükəsizlik başlıqları (CSP, HSTS, Referrer-Policy) və buraxılışdan əvvəl yoxlama əlavə et. | Baza səviyyəsini yüksəldir və reqressiyaları aşkarlayır. |

### 6.2 Gücləndirilmiş giriş axını

```js
import argon2 from 'argon2';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import { RateLimiterRedis } from 'rate-limiter-flexible';

app.disable('x-powered-by');
app.set('trust proxy', 1); // use when the app is behind a reverse proxy

// created once at startup, with the same Argon2id parameters
const DUMMY_HASH = await argon2.hash(crypto.randomBytes(32).toString('hex'),
  { type: argon2.argon2id, memoryCost: 65536, timeCost: 3, parallelism: 1 });

const limiter = new RateLimiterRedis({
  storeClient: redis, keyPrefix: 'login', points: 10, duration: 60, blockDuration: 60
});

const acctLimiter = new RateLimiterRedis({ storeClient: redis,
  keyPrefix: 'login_acct', points: 30, duration: 900 }); // per account, independent of IP
// if the account limit is exceeded: NO hard block, require server-verified CAPTCHA

const ipLimiter = new RateLimiterRedis({
  storeClient: redis, keyPrefix: 'login_ip', points: 20, duration: 60
});

app.post('/rest/user/login', async (req, res) => {
  const { email, password, captchaToken } = req.body ?? {};
  const normalized = String(email || '').toLowerCase();
  const key = `${req.ip}:${normalized}`;

  // 1. Rate limit by IP and IP:email
  try {
    await ipLimiter.consume(req.ip);
    await limiter.consume(key);
  } catch {
    res.set('Retry-After', '60');
    return res.status(429).json({ error: 'Too many attempts.' });
  }

  // 2. Per-account limit: no hard block, server-side CAPTCHA requirement
  const acctState = await acctLimiter.get(normalized);
  const captchaRequired = Boolean(acctState && acctState.consumedPoints >= 30);
  if (captchaRequired && !(await verifyCaptcha(captchaToken))) {
    return res.status(401).json({ error: 'Invalid email or password.', captchaRequired: true });
  }

  // 3. Parameterised query, only the fields needed
  const user = await db.get(
    'SELECT id, email, password_hash, role FROM Users WHERE email=?', [email]);

  // 4. Dummy-hash timing fix plus Argon2id verification
  const ok = await argon2.verify(user ? user.password_hash : DUMMY_HASH, password);
  if (!user || !ok) {
    await acctLimiter.consume(normalized); // failed attempts only
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  // 5. Minimal JWT in an HttpOnly cookie
  const token = jwt.sign(
    { sub: user.id, role: user.role },
    privateKey,
    { algorithm: 'RS256', expiresIn: '15m', jwtid: crypto.randomUUID() }
  );
  res.cookie('session', token, {
    httpOnly: true, secure: true, sameSite: 'strict', maxAge: 15 * 60 * 1000, path: '/'
  });
  res.json({ ok: true });
});
```

Reverse proxy arxasında `app.set('trust proxy', 1)` olmadan `req.ip` yanlış olur. Bütün müştərilər eyni limiter açarını paylaşır. 5.5-dəki `lockedUntil` və `mailSent` soft-lock məntiqi bu axına eyni ardıcıllıqla əlavə edilir.

### 6.3 Startap üçün yoxlama siyahısı

- Email sahəsində `' OR 1=1--` HTTP 401 qaytarır və token vermir.

- 300 sürətli səhv şifrə `Retry-After` ilə HTTP 429 yaradır. İki səhv isə yox.

- Düzgün şifrə cool-down-dan sonra yenə işləyir. Real istifadəçi qalıcı bloklanmır.

- Mövcud email və yeni email ilə qeydiyyat eyni cavabı qaytarır. Yalnız email qutusu fərqlənir.

- Decode edilmiş token yalnız `sub`, `role`, `iat`, `exp`, `jti` daşıyır. Şifrə hash-i yoxdur.

- Sessiya cookie-si `HttpOnly`, `Secure` və `SameSite=Strict`-dir.

- Yanlış marşrut request ID olan ümumi xəta qaytarır. Stack trace yoxdur.

- Admin şifrəsi güclüdür, rotasiya olunur və MFA ilə qorunur.

`fixed_app/` qovluğunda işlək gücləndirilmiş nümunə tətbiq var. O, yalnız Python standart kitabxanasından istifadə edir. Tətbiq parametrləşdirilmiş sorğunu, PBKDF2-HMAC-SHA256 ilə şifrə hashlənməsini, hesab və IP üzrə soft rate limiti, ümumi xətaları və imzalanmış `HttpOnly` sessiya cookie-sini göstərir. `fixed_app/README.md` faylında bir sətirlik işə salma əmri var. PBKDF2 parametrləri: PBKDF2-HMAC-SHA256, 600000 iterasiya, 16 baytlıq təsadüfi salt, 32 baytlıq törəmə açar. Bu, OWASP tövsiyəsinə uyğundur.

### 6.4 Düzəldilmiş versiya işdə

Nümunə tətbiq `http://127.0.0.1:3001` ünvanında lokal olaraq işə salındı və zəif tətbiq üçün istifadə olunan eyni brauzerlə test edildi. Aşağıdakı ekran görüntüləri gücləndirilmiş giriş səhifəsini, təkrar uğursuz cəhdlərdən sonra soft rate-limit cavabını və minimal, imzalanmış `HttpOnly` cookie ilə yaradılan sessiyanı göstərir.

![Şəkil 16. Gücləndirilmiş nümunə giriş: parametrləşdirilmiş sorğu, PBKDF2-HMAC-SHA256, soft rate limit, ümumi xətalar.](screenshots/fig16_fixed_login.png)

![Şəkil 17. Təkrar uğursuz cəhdlərdən sonra nümunə qısa cool-down ilə HTTP 429 qaytarır. Qalıcı hesab bloklaması yoxdur.](screenshots/fig17_fixed_rate_limit.png)

![Şəkil 18. Etibarlı sessiya. Token yalnız sub, email, role, iat, exp, jti daşıyır və şifrə hash-i yoxdur.](screenshots/fig18_fixed_dashboard.png)

### 6.5 Qarşılaşılan Çətinliklər və Öyrənilənlər

Təkrarlama mərhələsində JWT tokeninin dekodlaşdırılması zamanı əvvəlcə payload hissəsindəki hash-in saltsız MD5 olduğunu nəzərdən qaçırdım. mitmproxy ilə sorğuları daha diqqətli incələyəndən sonra bu kriptoqrafik zəifliyi aşkar edə bildim. Bu, mənim üçün təhlükəsizlik təhlilində detalların nə qədər vacib olduğunu bir daha göstərdi.

## 7. Etika və hüquqi qeyd

Bu hesabat yalnız təhsil məqsədli lokal laboratoriya (OWASP Juice Shop) üçün hazırlanmışdır. Real sistemlərdə bu cür testlər yalnız yazılı icazə ilə və məsul açıqlama (Responsible Disclosure) prinsiplərinə uyğun aparılmalıdır.

AI alətləri yoxlamanı təşkil etməyə və hesabatın ilkin variantını hazırlamağa kömək üçün istifadə edildi. Hər zəiflik laboratoriyada əl ilə təkrar göstərildi. Əlavədəki ekran görüntüləri və sorğular bu mühitdən alınan real sübutlardır. Hər addım və hər düzəliş izah oluna bilər.



<!-- pagebreak -->

## 8. Əlavə: sübut indeksi və yenidən yoxlama

### 8.1 Sübut indeksi

| Şəkil | Nə göstərir | Fayl |
|---|---|---|
| 1 | Docker mühiti, Juice Shop 20.5.0, HTTP 200 | `screenshots/fig01_environment.png` |
| 2 | Giriş səhifəsi | `screenshots/fig02_login_page.png` |
| 3 | Email sahəsində SQL injection payload-u | `screenshots/fig03_sqli_payload.png` |
| 4 | “Login Admin” challenge-i həll olunub | `screenshots/fig04_sqli_success.png` |
| 5 | Hesab menyusunda `admin@juice-sh.op` | `screenshots/fig05_sqli_admin_session.png` |
| 6 | mitmproxy: `' OR 1=1--` sorğusu, HTTP 200 | `screenshots/fig06_mitm_request.png` |
| 7 | mitmproxy: admin tokeni olan cavab | `screenshots/fig07_mitm_response.png` |
| 8 | Score Board: “Login Admin” həll olunub | `screenshots/fig08_scoreboard_login_admin.png` |
| 9 | “Password Strength” `admin123` ilə həll olunub | `screenshots/fig09_weak_password_login.png` |
| 10 | Zəif şifrə girişindən sonra admin sessiyası | `screenshots/fig10_weak_password_admin_session.png` |
| 11 | Score Board: “Password Strength” həll olunub | `screenshots/fig11_scoreboard_password_strength.png` |
| 12 | Decode edilmiş JWT və `MD5("admin123")` uyğunluğu | `screenshots/fig12_jwt_md5.png` |
| 13 | Qeydiyyat “Email must be unique” göstərir | `screenshots/fig13_user_enumeration.png` |
| 14 | 300 cəhd, 6.0 saniyə, məhdudlaşdırma yoxdur | `screenshots/fig14_rate_limit.png` |
| 15 | Daxili yolları olan Express stack trace-i | `screenshots/fig15_error_stacktrace.png` |
| 16 | Gücləndirilmiş nümunə: giriş səhifəsi | `screenshots/fig16_fixed_login.png` |
| 17 | Gücləndirilmiş nümunə: soft rate-limit cavabı | `screenshots/fig17_fixed_rate_limit.png` |
| 18 | Nümunə: minimal sessiya | `screenshots/fig18_fixed_dashboard.png` |

### 8.2 Xam sübut faylları

| Fayl | Məzmun |
|---|---|
| `evidence/sqli_request_response.json` | SQL injection sorğusunun dəqiq gövdəsi və cavab xülasəsi. |
| `evidence/admin_token.txt` | SQL injection girişinin verdiyi admin JWT-si. Yalnız lab üçündür. |
| `evidence/jwt_payload.json` | Decode edilmiş JWT header və payload-u, daxildəki hash və MD5 uyğunluğu. |
| `evidence/rate_limit_output.txt` | 300 cəhdli rate-limit testinin düz mətn çıxışı. |
| `evidence/error_response.html` | `GET /rest/user/1` tərəfindən qaytarılan Express stack-trace səhifəsi. |

### 8.3 Yenidən yoxlama əmrləri

```bash
# 1. Start the lab (Docker)
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop:latest

# 2. SQL injection (expects HTTP 200 + admin token before the fix)
curl -s -X POST http://localhost:3000/rest/user/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"'"'"' OR 1=1--","password":"anything"}'

# 3. Weak administrator credentials (expects HTTP 200 before the fix)
curl -s -X POST http://localhost:3000/rest/user/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@juice-sh.op","password":"admin123"}'

# 4. User enumeration (expects HTTP 400 "email must be unique" before the fix)
curl -s -X POST http://localhost:3000/api/Users \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@juice-sh.op","password":"Whatever123!","passwordRepeat":"Whatever123!","securityQuestion":{"id":1},"securityAnswer":"x"}'

# 5. Verbose error page (expects HTTP 500 + stack trace before the fix)
curl -s http://localhost:3000/rest/user/1

# 6. Clean up
docker rm -f juice-shop mitmproxy

docker run -d --name mitmproxy --network host mitmproxy/mitmproxy:latest mitmweb --web-host 0.0.0.0 --set web_password=nvpl
```
