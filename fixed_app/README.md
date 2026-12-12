# Təhlükəsizləşdirilmiş (Hardened) Nümunə Tətbiq

Hesabatdakı həll yollarının kiçik, işlək nümunəsi. Yalnız **Python standart kitabxanası** istifadə edir. Əlavə paket quraşdırmaq lazım deyil.

Bir sətirlik işə salma əmri:

```bash
cd fixed_app && python3 server.py
```

Sonra `http://127.0.0.1:3001` ünvanını açın.

Demo giriş: `demo@example.com` / `CorrectHorseBattery9!`

`users.db` faylı ilk işə salmada `server.py`-nin yanında avtomatik yaradılır. Demo vəziyyəti sıfırlamaq üçün onu silin.

## Nəyi göstərir

| Hesabatdakı zəiflik | Bu tətbiqdə həll |
|---|---|
| SQL injection | Parametrləşdirilmiş SQLite sorğusu: `SELECT ... WHERE email = ?` və bağlanmış dəyər. |
| Zəif və default giriş məlumatları | Güclü demo şifrəsi. Qeydiyyatda 12+ simvol siyasəti var. Real mühitdə sızmış şifrələr yoxlaması da əlavə edilməlidir. |
| Saltsız MD5 və JWT-də hash | PBKDF2-HMAC-SHA256, 600000 iterasiya, 16 baytlıq təsadüfi salt, 32 baytlıq törəmə açar. Sessiya tokeni yalnız `sub`, `email`, `role`, `iat`, `exp`, `jti` daşıyır. |
| Brute-force qarşısı alınmır | `IP` və `email` üzrə soft sliding-window rate limit. 60 saniyədə 5 uğursuz cəhd, sonra `Retry-After` ilə HTTP 429. 3 uğursuz cəhddən sonra progressive delay var. Qalıcı bloklama yoxdur. |
| User enumeration | Qeydiyyat email-in mövcud olub-olmamasından asılı olmayaraq həmişə eyni `202` mesajını qaytarır. Giriş həmişə eyni `401` mesajını qaytarır. Mövcud olmayan istifadəçi üçün də PBKDF2 yoxlaması aparılır. |
| Stack trace və məlumat sızması | Ümumi xəta səhifələri var. Detallı xətalar müştəriyə qaytarılmır. |
| Sessiya idarəetməsi | Minimal HMAC-SHA256 imzalı token, `HttpOnly` və `SameSite=Strict` cookie, 15 dəqiqəlik müddət. |

## Timing side-channel düzəlişi

`DUMMY_HASH` eyni PBKDF2 parametrləri ilə bir dəfə yaradılır. İstifadəçi tapılmayanda kod yenə də PBKDF2 yoxlaması aparır:

```python
stored = user[2] if user else DUMMY_HASH
password_ok = verify_password(password, stored)
authenticated = bool(user) and password_ok
```

Beləliklə “istifadəçi yoxdur” və “şifrə səhvdir” yolları eyni hesablama yolundan keçir. Cavab vaxtı ilə hesabın mövcudluğunu müəyyən etmək çətinləşir. Bu, tam həll deyil. Real sistemdə sabit vaxtlı müqayisə, rate limiting və monitorinq də lazımdır.

## Niyə PBKDF2, Argon2id deyil?

Hesabat Argon2id tövsiyə edir. Bu nümunə yalnız standart kitabxana ilə işləmək üçün `hashlib.pbkdf2_hmac("sha256", ...)` istifadə edir. Parametrlər: **600000 iterasiya, 16 baytlıq təsadüfi salt, 32 baytlıq törəmə açar**. Bu, OWASP tövsiyəsinə uyğundur. Real mühitdə Argon2id və ya yüksək cost ilə bcrypt, həmçinin `argon2-cffi` kimi kitabxana istifadə edin. Əsas prinsiplər eynidir: unikal təsadüfi salt, yavaş KDF və sabit vaxtlı müqayisə.

## Təhlil və Həll Yanaşması: qısa cavab

İki səhvdən sonra hesabı bloklamazdım. Hesab və IP üzrə kiçik token bucket, progressive delay, yalnız anormal davranışdan sonra server-side CAPTCHA, davamlı sui-istifadə üçün email ilə açılan müvəqqəti soft lockout, sızmış şifrələr yoxlaması və adminlər üçün MFA birləşdirərdim. Real istifadəçi iki səhv etdikdə bütün hədlərin altında qalır. Dəqiqədə 1000 cəhd edən hücumçu saniyələr içində rate limitə və challenge-ə çatır. Tam cavab və cədvəl əsas `README.md` faylında və hesabatın 5-ci bölməsindədir.

## Real mühit qeydləri

- HTTPS üzərində işlədin. Sessiya cookie-sinə `Secure` əlavə edin.
- Rate-limit sayğaclarını Redis-də saxlayın ki, bir neçə instansiya arasında paylaşılsın.
- Yaddaşdakı soft limiti `rate-limiter-flexible` və ya edge/WAF qaydası ilə əvəz edin. Anomaliyadan sonra CAPTCHA və ya proof-of-work əlavə edin.
- Argon2id, real email təsdiqi, administratorlar üçün MFA və signing key üçün secrets manager istifadə edin. Demo hər işə düşəndə müvəqqəti secret yaradır. Sessiyalar restartdan sonra davam etmir.
- Uğursuz giriş nümunələri üçün strukturlaşdırılmış audit loqu və xəbərdarlıq əlavə edin.
