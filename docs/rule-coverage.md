# Code rule coverage

32 original structural rules across 12 language parsers.
Each rule has positive and safe fixtures exercised by the opt-in live tests.
These are review leads, not comprehensive framework verification or proof of exploitability.

| Language | Selected extensions |
| --- | --- |
| python | .py |
| javascript | .js, .jsx, .mjs, .cjs |
| typescript | .ts, .tsx |
| go | .go |
| java | .java |
| csharp | .cs |
| php | .php |
| ruby | .rb |
| kotlin | .kt, .kts |
| swift | .swift |
| rust | .rs |
| dart | .dart |

| Rule | Languages | Framework / API | Control |
| --- | --- | --- | --- |
| vpad.python-shell-command | python | Language/API pattern | SECURITY-08 |
| vpad.python-dynamic-evaluation | python | Language/API pattern | SECURITY-08 |
| vpad.python-unsafe-deserialization | python | Language/API pattern | SECURITY-08 |
| vpad.python-sql-formatting | python | Language/API pattern | SECURITY-09 |
| vpad.python-tls-verification | python | Language/API pattern | SECURITY-15 |
| vpad.javascript-dynamic-evaluation | javascript, typescript | Language/API pattern | SECURITY-08 |
| vpad.javascript-html-sink | javascript, typescript | Language/API pattern | SECURITY-10 |
| vpad.javascript-shell-command | javascript, typescript | Language/API pattern | SECURITY-08 |
| vpad.django-csrf-exemption | python | Django | SECURITY-11 |
| vpad.flask-debug-server | python | Flask | SECURITY-18 |
| vpad.fastapi-credentialed-wildcard-cors | python | FastAPI/Starlette | SECURITY-16 |
| vpad.express-untrusted-redirect | javascript, typescript | Express | SECURITY-08 |
| vpad.react-raw-html | javascript, typescript | React | SECURITY-10 |
| vpad.angular-sanitizer-bypass | javascript, typescript | Angular | SECURITY-10 |
| vpad.go-shell-command | go | Language/API pattern | SECURITY-08 |
| vpad.go-tls-verification | go | Language/API pattern | SECURITY-15 |
| vpad.go-sql-concatenation | go | Language/API pattern | SECURITY-09 |
| vpad.java-jdbc-sql-concatenation | java | JDBC | SECURITY-09 |
| vpad.spring-csrf-disabled | java | Spring Security | SECURITY-11 |
| vpad.csharp-sql-concatenation | csharp | Language/API pattern | SECURITY-09 |
| vpad.aspnet-wildcard-cors | csharp | ASP.NET Core | SECURITY-16 |
| vpad.php-dynamic-evaluation | php | Language/API pattern | SECURITY-08 |
| vpad.laravel-sql-concatenation | php | Laravel | SECURITY-09 |
| vpad.rails-sql-concatenation | ruby | Rails | SECURITY-09 |
| vpad.rails-csrf-disabled | ruby | Rails | SECURITY-11 |
| vpad.kotlin-runtime-execution | kotlin | Language/API pattern | SECURITY-08 |
| vpad.android-webview-file-access | kotlin | Android WebView | SECURITY-10 |
| vpad.swift-webkit-html | swift | WebKit | SECURITY-10 |
| vpad.rust-shell-command | rust | Language/API pattern | SECURITY-08 |
| vpad.diesel-formatted-sql | rust | Diesel | SECURITY-09 |
| vpad.dart-certificate-bypass | dart | Language/API pattern | SECURITY-15 |
| vpad.flutter-webview-javascript | dart | Flutter WebView | SECURITY-10 |

Only selected extensions are copied into the code snapshot. Other languages,
framework behavior, runtime permissions and cross-file data flows require further review.
Semgrep Community Edition parser maturity and supported syntax vary by language;
parse errors and missing selected files remain partial coverage.
