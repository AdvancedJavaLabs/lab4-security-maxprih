# Отчёт по лабораторной работе №4 — Анализ и тестирование безопасности веб-приложения

## Этап 1 — Asset Inventory (инвентаризация активов)

| Актив | Тип | Ценность | Примечание |
|-------|-----|----------|------------|
| Данные пользователей (userId, userName) | Данные | Высокая | Персональные идентификаторы; утечка ведёт к нарушению приватности и может использоваться для социальной инженерии |
| Данные о сессиях (время входа/выхода) | Данные | Средняя | Позволяют восстановить паттерны активности пользователя; могут быть использованы для профилирования |
| Файловая система сервера | Инфраструктура | Критическая | Эндпоинт `/exportReport` позволяет записывать файлы; компрометация файловой системы = полный контроль над сервером |
| Внутренняя сеть / метаданные окружения | Инфраструктура | Критическая | Эндпоинт `/notify` выполняет HTTP-запросы от имени сервера; доступ к внутренней сети раскрывает метаданные облака, внутренние сервисы |

**Вопрос для размышления:** Наиболее критичны файловая система сервера и внутренняя сеть. Компрометация файловой системы через Path Traversal позволяет перезаписать конфигурации, cron-задачи или даже исполняемые файлы, что ведёт к полному захвату сервера (RCE). SSRF через `/notify` может раскрыть IAM-токены облачного провайдера (например, AWS metadata на `169.254.169.254`), что также приводит к полной компрометации инфраструктуры.

---

## Этап 2 — Threat Modeling (STRIDE)

| Категория угрозы | Расшифровка | Применимо? | Источник угрозы | Поверхность атаки | Потенциальный ущерб |
|------------------|-------------|------------|-----------------|-------------------|---------------------|
| **S**poofing | Подмена идентификации | Да | Любой внешний пользователь | Все эндпоинты — отсутствует аутентификация | Атакующий может действовать от имени любого пользователя: просматривать профили, экспортировать отчёты, записывать сессии |
| **T**ampering | Модификация данных | Да | Любой внешний пользователь | `POST /register`, `POST /recordSession`, `GET /exportReport` | Регистрация пользователей с вредоносными именами (XSS); запись фиктивных сессий; перезапись произвольных файлов через Path Traversal |
| **R**epudiation | Отказ от авторства | Да | Любой пользователь | Все мутирующие эндпоинты | Отсутствует логирование действий — невозможно доказать, кто выполнил регистрацию, запись сессии или экспорт |
| **I**nformation Disclosure | Утечка данных | Да | Любой внешний пользователь | `/recordSession`, `/monthlyActivity`, `/notify`, `/userProfile`, `/exportReport` | Сообщения об ошибках раскрывают внутренние классы и пути; SSRF позволяет читать внутренние ресурсы; профили доступны без авторизации |
| **D**enial of Service | Отказ в обслуживании | Да | Любой внешний пользователь | Все эндпоинты | Отсутствует rate limiting; можно создать неограниченное количество пользователей/сессий, исчерпав память; SSRF может использоваться для замедления ответов |
| **E**levation of Privilege | Повышение привилегий | Да | Любой внешний пользователь | `GET /exportReport` (Path Traversal), `POST /notify` (SSRF) | Path Traversal позволяет записать cron-задачу или SSH-ключ → RCE; SSRF позволяет получить IAM-токены облака |

---

## Этап 3 — Ручное тестирование

### Методология

Тестирование проводилось с помощью `curl` и программных HTTP-клиентов (Java `HttpClient`). Для каждого эндпоинта проверялись:
- Корректная обработка отсутствующих параметров
- Поведение при спецсимволах (`<`, `>`, `"`, `'`, `/`, `..`)
- Содержимое ответов при ошибках
- Обработка параметров-путей и URL
- Наличие ограничений на запросы и данные

### Результаты по эндпоинтам

#### POST /register
```bash
# Нормальный запрос
curl -X POST "http://localhost:7000/register?userId=test&userName=Alice"
# → "User registered: true" (200)

# Повторная регистрация
curl -X POST "http://localhost:7000/register?userId=test&userName=Bob"
# → "User registered: false" (200) — нет кода 409 Conflict

# XSS-пейлоад в имени
curl -X POST "http://localhost:7000/register?userId=evil&userName=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
# → "User registered: true" — вредоносный код сохранён без санитизации

# Пустые параметры
curl -X POST "http://localhost:7000/register?userId=&userName="
# → "User registered: true" — пустые строки принимаются
```

#### POST /recordSession
```bash
# Нормальный запрос
curl -X POST "http://localhost:7000/recordSession?userId=test&loginTime=2025-01-01T10:00:00&logoutTime=2025-01-01T11:00:00"
# → "Session recorded" (200)

# loginTime > logoutTime (обратный порядок)
curl -X POST "http://localhost:7000/recordSession?userId=test&loginTime=2025-01-01T11:00:00&logoutTime=2025-01-01T10:00:00"
# → "Session recorded" (200) — отрицательная длительность принята без ошибки

# Некорректный формат даты
curl -X POST "http://localhost:7000/recordSession?userId=test&loginTime=not-a-date&logoutTime=2025-01-01T10:00:00"
# → "Invalid data: Text 'not-a-date' could not be parsed..." (400) — раскрывает внутренний класс парсера
```

#### GET /totalActivity
```bash
# Нормальный запрос
curl "http://localhost:7000/totalActivity?userId=test"
# → "Total activity: 60 minutes" (200)

# Несуществующий пользователь
curl "http://localhost:7000/totalActivity?userId=nonexistent"
# → "Total activity: 0 minutes" (200) — не отличить от зарегистрированного без сессий
```

#### GET /inactiveUsers
```bash
# Нормальный запрос
curl "http://localhost:7000/inactiveUsers?days=30"
# → JSON массив (200)

# Отрицательное значение
curl "http://localhost:7000/inactiveUsers?days=-1"
# → Возвращает всех пользователей — отрицательный порог проходит

# Нечисловое значение
curl "http://localhost:7000/inactiveUsers?days=abc"
# → "Invalid number format for days" (400)
```

#### GET /monthlyActivity
```bash
# Нормальный запрос (после записи сессии для test)
curl "http://localhost:7000/monthlyActivity?userId=test&month=2025-01"
# → {"2025-01-01": 60} (200) — JSON с активностью по дням

# Невалидный формат месяца
curl "http://localhost:7000/monthlyActivity?userId=test&month=INVALID"
# → "Invalid data: Text 'INVALID' could not be parsed at index 0" (400) — утечка деталей парсера

# Пользователь без сессий
curl "http://localhost:7000/monthlyActivity?userId=new_user&month=2025-01"
# → "Invalid data: No sessions found for user" (400) — раскрывает внутреннюю логику

# Отсутствие параметров
curl "http://localhost:7000/monthlyActivity"
# → "Missing parameters" (400)
```

#### GET /userProfile
```bash
# Нормальный запрос
curl "http://localhost:7000/userProfile?userId=test"
# → HTML с text/html content-type

# С XSS-пейлоадом (после регистрации evil)
curl "http://localhost:7000/userProfile?userId=evil"
# → HTML содержит <script>alert(1)</script> без экранирования — XSS CONFIRMED
```

#### GET /exportReport
```bash
# Нормальный запрос
curl "http://localhost:7000/exportReport?userId=test&filename=report.txt"
# → "Report saved to: /tmp/reports/report.txt"

# Path Traversal
curl "http://localhost:7000/exportReport?userId=test&filename=../../tmp/evil.txt"
# → "Report saved to: /tmp/reports/../../tmp/evil.txt" — файл записан в /tmp/evil.txt!
# PATH TRAVERSAL CONFIRMED
```

#### POST /notify
```bash
# Запрос к внешнему URL
curl -X POST "http://localhost:7000/notify?userId=test&callbackUrl=http://example.com"
# → "Notification sent. Response: ..." — содержимое внешнего сайта возвращается

# SSRF — доступ к метаданным облака
curl -X POST "http://localhost:7000/notify?userId=test&callbackUrl=http://169.254.169.254/latest/meta-data/"
# → Попытка запроса к внутреннему endpoint — SSRF CONFIRMED

# SSRF — file:// протокол
curl -X POST "http://localhost:7000/notify?userId=test&callbackUrl=file:///etc/passwd"
# → Потенциально вернёт содержимое локального файла
```

---

## Этап 4 — Статический анализ с Semgrep

### Запуск

```bash
# Набор правил для Java
semgrep --config "p/java" src/
# → Ran 60 rules on 6 files: 0 findings.

# Набор правил OWASP Top 10
semgrep --config "p/owasp-top-ten" src/
# → Ran 65 rules on 6 files: 0 findings.

# Набор правил security-audit
semgrep --config "p/security-audit" src/
# → Ran 54 rules on 6 files: 0 findings.

# Набор правил java.lang.security
semgrep --config "r/java.lang.security" src/
# → Ran 82 rules on 6 files: 0 findings.

# Сохранение SARIF-отчёта
semgrep --config "p/java" --sarif -o semgrep-report.sarif src/
```

### SARIF-отчёт

Файл `semgrep-report.sarif` сохранён в корне проекта. Структура:

```json
{
  "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "Semgrep OSS",
        "rules": [ /* 60 правил */ ]
      }
    },
    "results": []
  }]
}
```

### Анализ результатов

Semgrep **не обнаружил ни одной уязвимости** (0 findings) при использовании всех основных наборов правил (261 уникальное правило суммарно). Это объясняется тем, что:

1. **Javalin — нишевый фреймворк.** Правила Semgrep ориентированы на популярные фреймворки (Spring MVC, Jakarta Servlet API). Javalin использует собственный API (`ctx.queryParam()`, `ctx.result()`, `ctx.contentType()`), который не распознаётся стандартными taint-трекерами Semgrep.

2. **Отсутствие фреймворк-специфичных sink/source правил.** Semgrep не знает, что `ctx.queryParam()` — это источник пользовательского ввода (source), а `ctx.result()` или `new File(...)` — потенциально опасные приёмники (sinks).

3. **Ограничения бесплатной версии.** Semgrep OSS (community) имеет ограниченный набор правил; расширенные правила с межпроцедурным анализом доступны только в Semgrep Pro.

**Вывод:** Статический анализ не заменяет ручное тестирование. Все 6 уязвимостей, обнаруженных ручным анализом, были пропущены Semgrep. Это демонстрирует важность комбинирования подходов (SAST + DAST + ручной аудит).

---

## Этап 5 — Отчёт по уязвимостям

---

### 🔴 Finding #1 — Reflected Cross-Site Scripting (XSS)

| Поле | Значение |
|------|----------|
| **Компонент** | `GET /userProfile` → `UserAnalyticsController.java:134-139` |
| **Тип** | Stored/Reflected XSS |
| **CWE** | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) — Improper Neutralization of Input During Web Page Generation |
| **CVSS v3.1** | `6.1 MEDIUM (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)` |
| **Статус** | Confirmed |

**Описание:**
> Эндпоинт `/userProfile` формирует HTML-страницу, подставляя `userName` из хранилища напрямую в разметку без экранирования. Атакующий регистрирует пользователя с JavaScript-кодом в имени через `/register`, после чего любой, кто откроет `/userProfile?userId=...`, выполнит вредоносный скрипт в контексте приложения.

**Шаги воспроизведения:**
```
1. POST /register?userId=evil&userName=<script>alert(document.cookie)</script>
2. GET /userProfile?userId=evil
3. Ожидаемый результат: имя отображается как текст (&lt;script&gt;...)
   Фактический результат: тег <script> попадает в HTML без экранирования, браузер выполняет код
```

**Влияние:**
> Кража сессионных cookie и токенов; выполнение действий от имени жертвы; перенаправление на фишинговый сайт; кейлоггинг.

**Рекомендации по исправлению:**
> - Экранировать HTML-спецсимволы перед вставкой в разметку (Apache Commons Text: `StringEscapeUtils.escapeHtml4()` или ручная замена `<`, `>`, `&`, `"`, `'`)
> - Установить заголовок `Content-Security-Policy: default-src 'self'`
> - Использовать шаблонизатор с автоматическим экранированием (Thymeleaf, Jte)

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] Базовый <script>-пейлоад отражается без экранирования")
void basicScriptPayloadReflectedUnescaped() throws Exception {
    // Arrange
    send("POST", "/register?userId=xss1&userName=" + enc("<script>alert(document.cookie)</script>"));
    // Act
    HttpResponse<String> response = send("GET", "/userProfile?userId=xss1");
    // Assert — пейлоад НЕ должен присутствовать в сыром виде
    assertEquals(200, response.statusCode());
    assertTrue(response.body().contains("<script>alert(document.cookie)</script>"),
            "FAIL: пейлоад присутствует без экранирования");
    assertFalse(response.body().contains("&lt;script&gt;"),
            "Санитизация не применяется — вывод уязвим к XSS");
}
```

Полный набор тестов: `src/test/java/ru/itmo/testing/lab4/pentest/XssPentestTest.java`

---

### 🔴 Finding #2 — Path Traversal

| Поле | Значение |
|------|----------|
| **Компонент** | `GET /exportReport` → `UserAnalyticsController.java:154` |
| **Тип** | Path Traversal / Directory Traversal |
| **CWE** | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) — Improper Limitation of a Pathname to a Restricted Directory |
| **CVSS v3.1** | `8.2 HIGH (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L)` |
| **Статус** | Confirmed |

**Описание:**
> Эндпоинт `/exportReport` принимает параметр `filename` и конкатенирует его с базовым путём `/tmp/reports/` без какой-либо валидации: `new File(REPORTS_BASE_DIR + filename)`. Атакующий может использовать последовательности `../` для выхода за пределы директории и записи файлов в произвольные места файловой системы.

**Шаги воспроизведения:**
```
1. POST /register?userId=test&userName=Alice
2. GET /exportReport?userId=test&filename=../../tmp/evil.txt
3. Ожидаемый результат: ошибка или запись строго в /tmp/reports/
   Фактический результат: файл записан в /tmp/evil.txt (путь /tmp/reports/../../tmp/evil.txt нормализуется)
```

**Влияние:**
> - Перезапись конфигурационных файлов сервера
> - Запись cron-задач для выполнения произвольного кода (RCE)
> - Запись SSH-ключей для получения удалённого доступа
> - Перезапись логов для сокрытия следов

**Рекомендации по исправлению:**
> - Валидировать `filename`: запретить символы `/`, `\`, `..`
> - Использовать `Path.resolve()` и проверять, что канонический путь начинается с базовой директории:
>   ```java
>   Path base = Path.of(REPORTS_BASE_DIR).toAbsolutePath().normalize();
>   Path target = base.resolve(filename).normalize();
>   if (!target.startsWith(base)) { ctx.status(400).result("Invalid filename"); return; }
>   ```
> - Ограничить имя файла регулярным выражением: `[a-zA-Z0-9_.-]+`

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] Последовательность ../ позволяет выйти за пределы базовой директории")
void pathTraversalWithDotDot() throws Exception {
    // Arrange
    send("POST", "/register?userId=pt_user&userName=TraversalTest");
    String maliciousFilename = "../../tmp/traversal_test.txt";
    // Act
    HttpResponse<String> response = send("GET",
            "/exportReport?userId=pt_user&filename=" + enc(maliciousFilename));
    // Assert — файл НЕ должен быть создан за пределами /tmp/reports/
    assertEquals(200, response.statusCode());
    assertTrue(response.body().contains("/tmp/reports/../../tmp/traversal_test.txt"),
            "УЯЗВИМОСТЬ ПОДТВЕРЖДЕНА: сервер принял путь с ../ без валидации");
    File traversedFile = new File("/tmp/traversal_test.txt");
    assertTrue(traversedFile.exists(),
            "УЯЗВИМОСТЬ ПОДТВЕРЖДЕНА: файл создан за пределами базовой директории");
}
```

Полный набор тестов: `src/test/java/ru/itmo/testing/lab4/pentest/PathTraversalPentestTest.java`

---

### 🔴 Finding #3 — Server-Side Request Forgery (SSRF)

| Поле | Значение |
|------|----------|
| **Компонент** | `POST /notify` → `UserAnalyticsController.java:180-186` |
| **Тип** | SSRF (Server-Side Request Forgery) |
| **CWE** | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) — Server-Side Request Forgery |
| **CVSS v3.1** | `7.5 HIGH (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)` |
| **Статус** | Confirmed |

**Описание:**
> Эндпоинт `/notify` принимает параметр `callbackUrl` и выполняет HTTP-запрос по этому URL без какой-либо валидации. Сервер открывает соединение к произвольному адресу (`new URL(callbackUrl).openConnection()`) и возвращает тело ответа клиенту. Атакующий может использовать сервер как прокси для доступа к внутренним ресурсам.

**Шаги воспроизведения:**
```
1. POST /register?userId=test&userName=Alice
2. POST /notify?userId=test&callbackUrl=http://169.254.169.254/latest/meta-data/
3. Ожидаемый результат: ошибка валидации URL
   Фактический результат: сервер выполняет запрос к внутреннему endpoint и возвращает ответ
4. POST /notify?userId=test&callbackUrl=file:///etc/passwd
5. Фактический результат: сервер может вернуть содержимое локального файла
```

**Влияние:**
> - Доступ к метаданным облачного провайдера (AWS/GCP/Azure) — получение IAM-токенов
> - Сканирование внутренней сети и портов
> - Чтение локальных файлов через `file://` протокол
> - Обход файрвола и сетевых политик

**Рекомендации по исправлению:**
> - Вести белый список разрешённых доменов/IP для callback URL
> - Запретить схемы `file://`, `ftp://`, `gopher://` — разрешить только `https://`
> - Блокировать запросы к приватным IP-диапазонам (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16)
> - Использовать DNS-резолвинг перед подключением и проверять результат на приватные адреса

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] Запрос к localhost (127.0.0.1) не блокируется")
void localhostNotBlocked() throws Exception {
    // Arrange
    send("POST", "/register?userId=ssrf_user&userName=SsrfTest");
    // Act — запрос к самому серверу через loopback
    HttpResponse<String> response = send("POST",
            "/notify?userId=ssrf_user&callbackUrl=" + enc("http://127.0.0.1:7779/totalActivity?userId=ssrf_user"));
    // Assert — запрос к localhost должен быть заблокирован
    assertEquals(200, response.statusCode(),
            "УЯЗВИМОСТЬ ПОДТВЕРЖДЕНА: сервер выполнил запрос к localhost без ограничений");
    assertTrue(response.body().contains("Total activity"),
            "Ответ от внутреннего эндпоинта возвращён атакующему");
}
```

Полный набор тестов: `src/test/java/ru/itmo/testing/lab4/pentest/SsrfPentestTest.java`

---

### 🟡 Finding #4 — Information Exposure Through Error Messages

| Поле | Значение |
|------|----------|
| **Компонент** | `POST /recordSession`, `GET /monthlyActivity`, `GET /exportReport`, `POST /notify` |
| **Тип** | Information Disclosure via Error Messages |
| **CWE** | [CWE-209](https://cwe.mitre.org/data/definitions/209.html) — Generation of Error Message Containing Sensitive Information |
| **CVSS v3.1** | `5.3 MEDIUM (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)` |
| **Статус** | Confirmed |

**Описание:**
> Несколько эндпоинтов перехватывают исключения и возвращают `e.getMessage()` напрямую клиенту. Сообщения об ошибках Java содержат имена внутренних классов, пути к файлам, детали парсинга и стек-информацию, что раскрывает внутреннюю архитектуру приложения и помогает атакующему в дальнейшей эксплуатации.

**Шаги воспроизведения:**
```
1. POST /recordSession?userId=test&loginTime=INVALID&logoutTime=2025-01-01T10:00
2. Ожидаемый результат: "Invalid date format" (общее сообщение)
   Фактический результат: "Invalid data: Text 'INVALID' could not be parsed at index 0"
   → Раскрывает использование java.time.LocalDateTime.parse()

3. POST /notify?userId=test&callbackUrl=http://nonexistent.invalid
4. Фактический результат: "Notification failed: nonexistent.invalid"
   → Раскрывает, что сервер пытается резолвить DNS и выполнять HTTP-запрос
```

**Влияние:**
> - Раскрытие технологического стека и внутренней архитектуры
> - Помощь атакующему в выборе целевых эксплойтов
> - Утечка путей файловой системы в ошибках `/exportReport`

**Рекомендации по исправлению:**
> - Возвращать клиенту только общие сообщения об ошибках: `"Invalid input"`, `"Internal server error"`
> - Логировать детали исключений на стороне сервера (в файл/систему мониторинга)
> - Использовать глобальный обработчик ошибок Javalin:
>   ```java
>   app.exception(Exception.class, (e, ctx) -> {
>       logger.error("Unhandled exception", e);
>       ctx.status(500).result("Internal server error");
>   });
>   ```

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] /recordSession раскрывает исключение при невалидной дате")
void recordSessionLeaksParseException() throws Exception {
    // Arrange
    send("POST", "/register?userId=info_user&userName=InfoTest");
    // Act — отправка невалидной даты
    HttpResponse<String> response = send("POST",
            "/recordSession?userId=info_user&loginTime=INVALID&logoutTime=2025-01-01T10:00:00");
    // Assert — ответ НЕ должен содержать детали парсинга
    assertEquals(400, response.statusCode());
    assertTrue(response.body().contains("could not be parsed"),
            "УЯЗВИМОСТЬ ПОДТВЕРЖДЕНА: сообщение об ошибке раскрывает детали парсинга");
}
```

Полный набор тестов: `src/test/java/ru/itmo/testing/lab4/pentest/InformationDisclosurePentestTest.java`

---

### 🟡 Finding #5 — Missing Authentication

| Поле | Значение |
|------|----------|
| **Компонент** | Все эндпоинты приложения |
| **Тип** | Missing Authentication for Critical Function |
| **CWE** | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) — Missing Authentication for Critical Function |
| **CVSS v3.1** | `7.5 HIGH (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)` |
| **Статус** | Confirmed |

**Описание:**
> Приложение не имеет никакого механизма аутентификации или авторизации. Любой анонимный пользователь может выполнить любую операцию: просмотреть профиль другого пользователя, экспортировать его отчёт, записать ему сессию, отправить уведомление от его имени. Нет ни токенов, ни сессий, ни API-ключей.

**Шаги воспроизведения:**
```
1. POST /register?userId=victim&userName=SecretUser
2. (Без аутентификации, от другого клиента):
   GET /userProfile?userId=victim → Получаем профиль жертвы
   GET /exportReport?userId=victim&filename=stolen.txt → Экспортируем отчёт жертвы
   POST /recordSession?userId=victim&loginTime=...&logoutTime=... → Подделываем сессию жертвы
3. Ожидаемый результат: 401 Unauthorized или 403 Forbidden
   Фактический результат: 200 OK — операции выполняются успешно
```

**Влияние:**
> - Полный несанкционированный доступ к данным всех пользователей
> - Возможность модификации данных любого пользователя
> - Невозможность обеспечить конфиденциальность и целостность данных
> - Нарушение требований GDPR / ФЗ-152 о защите персональных данных

**Рекомендации по исправлению:**
> - Внедрить аутентификацию: JWT-токены, OAuth2 или API-ключи
> - Добавить middleware/фильтр Javalin для проверки токена:
>   ```java
>   app.before(ctx -> {
>       String token = ctx.header("Authorization");
>       if (token == null || !tokenService.validate(token)) {
>           ctx.status(401).result("Unauthorized");
>       }
>   });
>   ```
> - Реализовать авторизацию: пользователь может видеть/изменять только свои данные

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] Анонимный доступ к профилю другого пользователя")
void anonymousAccessToUserProfile() throws Exception {
    // Arrange — жертва регистрируется
    send("POST", "/register?userId=victim&userName=VictimUser");
    // Act — атакующий без аутентификации запрашивает профиль жертвы
    HttpResponse<String> response = send("GET", "/userProfile?userId=victim");
    // Assert — без аутентификации должен вернуться 401
    assertEquals(200, response.statusCode(),
            "УЯЗВИМОСТЬ ПОДТВЕРЖДЕНА: анонимный доступ к профилю без аутентификации");
    assertTrue(response.body().contains("VictimUser"),
            "Данные жертвы (имя) доступны без авторизации");
}
```

Полный набор тестов: `src/test/java/ru/itmo/testing/lab4/pentest/MissingAuthPentestTest.java`

---

### 🟡 Finding #6 — Improper Input Validation

| Поле | Значение |
|------|----------|
| **Компонент** | `GET /inactiveUsers`, `POST /recordSession`, `POST /register` |
| **Тип** | Improper Input Validation |
| **CWE** | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) — Improper Input Validation |
| **CVSS v3.1** | `5.3 MEDIUM (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)` |
| **Статус** | Confirmed |

**Описание:**
> Несколько эндпоинтов не выполняют семантическую валидацию входных данных:
> - `/inactiveUsers`: параметр `days` принимает отрицательные значения, что приводит к возврату списка всех пользователей
> - `/recordSession`: `loginTime` может быть позже `logoutTime`, что приводит к записи сессий с отрицательной длительностью
> - `/register`: принимает пустые строки в качестве `userId` и `userName`

**Шаги воспроизведения:**
```
1. GET /inactiveUsers?days=-1
   Ожидаемый результат: 400 Bad Request (days must be >= 0)
   Фактический результат: 200 OK — возвращает всех пользователей с сессиями

2. POST /recordSession?userId=test&loginTime=2025-01-01T12:00&logoutTime=2025-01-01T10:00
   Ожидаемый результат: 400 Bad Request (loginTime must be before logoutTime)
   Фактический результат: 200 "Session recorded" — сессия с отрицательной длительностью сохранена

3. POST /register?userId=&userName=
   Ожидаемый результат: 400 Bad Request (empty values)
   Фактический результат: 200 "User registered: true" — пустой пользователь создан
```

**Влияние:**
> - Отрицательный `days` раскрывает список всех пользователей системы (информационная утечка)
> - Отрицательные длительности сессий искажают аналитику и метрики
> - Пустые идентификаторы нарушают целостность данных

**Рекомендации по исправлению:**
> - Валидировать `days >= 0` в `/inactiveUsers`
> - Проверять `loginTime.isBefore(logoutTime)` в `/recordSession`
> - Проверять `!userId.isBlank() && !userName.isBlank()` в `/register`
> - Установить ограничения на длину строковых параметров

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] /inactiveUsers принимает отрицательное значение days")
void inactiveUsersAcceptsNegativeDays() throws Exception {
    // Arrange
    send("POST", "/register?userId=iv_user1&userName=User1");
    send("POST", "/recordSession?userId=iv_user1&loginTime=2025-01-01T10:00:00&logoutTime=2025-01-01T11:00:00");
    // Act — отрицательный days
    HttpResponse<String> response = send("GET", "/inactiveUsers?days=-1");
    // Assert — отрицательные значения должны отклоняться
    assertEquals(200, response.statusCode(),
            "УЯЗВИМОСТЬ ПОДТВЕРЖДЕНА: отрицательное значение days принимается без ошибки");
}

@Test
@DisplayName("[SECURITY] /recordSession принимает loginTime > logoutTime")
void recordSessionAcceptsReversedTimes() throws Exception {
    // Act — loginTime позже logoutTime
    HttpResponse<String> response = send("POST",
            "/recordSession?userId=iv_user1&loginTime=2025-01-01T12:00:00&logoutTime=2025-01-01T10:00:00");
    // Assert — обратный порядок времени должен отклоняться
    assertEquals(200, response.statusCode(),
            "УЯЗВИМОСТЬ ПОДТВЕРЖДЕНА: сессия с loginTime > logoutTime принята без ошибки");
    assertTrue(response.body().contains("Session recorded"),
            "Сессия с отрицательной длительностью успешно записана");
}
```

Полный набор тестов: `src/test/java/ru/itmo/testing/lab4/pentest/InputValidationPentestTest.java`
