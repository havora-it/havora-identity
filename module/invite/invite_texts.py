"""Texte der Willkommensseite (start.<domain>), deutsch und englisch.

Sprache aus customer.locale (de_*: deutsch, sonst englisch). Platzhalter in
geschweiften Klammern setzt der Dienst ein (Werte HTML-maskiert).
"""

TEXTS = {
    "de": {
        "lang": "de",
        "title": "Willkommen",
        "steps": ("Link prüfen", "Passwort", "Zweiter Faktor", "Fertig"),
        "step_of": "Schritt {n} von 3",
        # Fehler (immer gleich, gleich ob unbekannt, abgelaufen, benutzt)
        "invalid_title": "Dieser Link funktioniert nicht",
        "invalid_text": "Der Einladungslink ist ungültig, abgelaufen oder wurde schon benutzt. Jeder Link gilt "
                        "nur einmal und nur für kurze Zeit.",
        "invalid_hint": "Bitten Sie Ihren Admin um eine neue Einladung.",
        "landing_title": "Willkommen bei {customer}",
        "landing_text": "Hier richten Sie Ihren Zugang ein. Öffnen Sie dazu den Einladungslink, den Sie von "
                        "Ihrem Admin bekommen haben.",
        "busy_title": "Zu viele Versuche",
        "busy_text": "Bitte warten Sie einige Minuten und versuchen Sie es dann erneut.",
        "unavailable_title": "Gerade nicht erreichbar",
        "unavailable_text": "Die Einrichtung ist im Moment nicht möglich. Bitte versuchen Sie es in einigen "
                            "Minuten erneut. Ihr Link bleibt gültig.",
        "expired_session_title": "Sitzung abgelaufen",
        "expired_session_text": "Die Einrichtung hat zu lange gedauert. Öffnen Sie den Einladungslink erneut; "
                                "er gilt, bis Ihr Zugang fertig eingerichtet ist.",
        # Schritt 2: Passwort
        "hello": "Hallo {name}",
        "intro": "Sie richten jetzt Ihren Zugang zu {customer} ein. Das dauert etwa fünf Minuten. Halten Sie "
                 "Ihr Smartphone bereit.",
        "account": "Ihr Benutzername",
        "account_or_mail": "Anmelden können Sie sich mit dem Benutzernamen oder Ihrer E-Mail-Adresse {mail}.",
        "password_head": "Eigenes Passwort festlegen",
        "password": "Neues Passwort",
        "password_repeat": "Passwort wiederholen",
        "rules_head": "So muss Ihr Passwort aussehen",
        "rules": ("mindestens {min_length} Zeichen – am einfachsten ein Satz aus mehreren Wörtern, "
                  "z. B. „Mein Hund frisst 3 Äpfel!“",
                  "drei von vier Zeichenarten: Großbuchstaben, Kleinbuchstaben, Ziffern, Sonderzeichen",
                  "nicht Ihr Name oder Benutzername"),
        "password_tip": "Merken Sie sich dieses Passwort gut – oder speichern Sie es in Ihrem Passwortsafe. "
                        "Niemand sonst kennt es, auch Ihr Admin nicht.",
        "password_submit": "Passwort festlegen",
        "err_mismatch": "Die beiden Passwörter stimmen nicht überein.",
        "err_empty": "Bitte geben Sie ein Passwort ein.",
        "err_too_short": "Das Passwort ist zu kurz: mindestens {min_length} Zeichen.",
        "err_policy": "Das Passwort erfüllt die Regeln nicht (Länge, Zeichenarten oder es enthält Ihren "
                      "Namen). Bitte wählen Sie ein anderes.",
        "err_failed": "Das Passwort konnte nicht gesetzt werden. Bitte versuchen Sie es erneut; hilft das "
                      "nicht, wenden Sie sich an Ihren Admin.",
        "password_done": "Ihr Passwort ist festgelegt.",
        "password_already": "Ihr Passwort haben Sie schon festgelegt. Richten Sie jetzt noch den zweiten Faktor ein.",
        # Schritt 3: TOTP
        "totp_head": "Zweiten Faktor einrichten",
        "totp_intro": "Bei jeder Anmeldung fragt {customer} neben dem Passwort nach einem Code aus einer "
                      "Authenticator-App auf Ihrem Smartphone. So kommt niemand an Ihr Konto, der nur Ihr "
                      "Passwort kennt.",
        "apps_head": "1. Authenticator-App installieren",
        "apps": "Geeignet sind zum Beispiel Bitwarden Authenticator, Ente Auth, Aegis (Android), Apple "
                "Passwörter (iPhone, ab iOS 18), Google Authenticator oder Microsoft Authenticator.",
        "not_vault": "Speichern Sie den Code nicht im selben Passwortsafe wie Ihr Passwort. Sonst schützt der "
                     "zweite Faktor nicht mehr, wenn jemand an den Passwortsafe kommt.",
        "scan_head": "2. QR-Code scannen",
        "scan": "Tippen Sie in der App auf „Konto hinzufügen“ bzw. „+“ und scannen Sie den QR-Code.",
        "manual": "Kein Scannen möglich? Schlüssel abtippen:",
        "kind": "Zeitbasiert (TOTP), {digits} Stellen, alle {period} Sekunden",
        "app_entry": "Eintrag in der App: {issuer} ({account})",
        "code_head": "3. Code eingeben",
        "code": "Code aus der App",
        "code_submit": "Bestätigen",
        "err_code": "Der Code stimmt nicht. Geben Sie den aktuellen Code aus der App ein (er wechselt alle "
                    "{period} Sekunden). Stimmt er weiterhin nicht, prüfen Sie die Uhrzeit Ihres Smartphones.",
        "err_totp_failed": "Der zweite Faktor konnte nicht gespeichert werden. Bitte versuchen Sie es erneut.",
        # Schritt 4: Fertig
        "done_title": "Fertig!",
        "done_text": "Ihr Zugang ist eingerichtet. Melden Sie sich ab jetzt mit Ihrem Benutzernamen, Ihrem "
                     "Passwort und dem Code aus der App an.",
        "links_head": "Ihre Anwendungen",
        "link_webmail": "E-Mail, Kalender und Kontakte",
        "link_cloud": "Dateien",
        "link_chat": "Chat",
        "link_vault": "Passwortsafe",
        "link_sso": "Anmeldeseite und Einstellungen",
        "devices_head": "Geräte einrichten",
        "devices": "Mailprogramme auf Smartphone oder PC (Thunderbird, Outlook, Apple Mail) und die Bulwark-App "
                   "richten Sie auf der Seite „Geräte und Zugänge“ ein (Kachel auf der Startseite, im Webmailer "
                   "unter Einstellungen → Geräte und Zugänge).",
        "devices_cert": "Damit Ihre Geräte den internen Adressen vertrauen, richten Sie auf jedem Gerät einmal das "
                        "Zertifikat ein:",
        "devices_cert_link": "Zertifikat einrichten",
        "link_used": "Dieser Einladungslink ist jetzt verbraucht. Sie können diese Seite schließen.",
        "new_tab": "öffnet in neuem Tab",
        "footer": "{customer} · Havora Workspace",
    },
    "en": {
        "lang": "en",
        "title": "Welcome",
        "steps": ("Check link", "Password", "Second factor", "Done"),
        "step_of": "Step {n} of 3",
        "invalid_title": "This link does not work",
        "invalid_text": "The invitation link is invalid, has expired or has already been used. Each link works "
                        "only once and only for a short time.",
        "invalid_hint": "Please ask your admin for a new invitation.",
        "landing_title": "Welcome to {customer}",
        "landing_text": "This is where you set up your account. Open the invitation link you received from your "
                        "admin.",
        "busy_title": "Too many attempts",
        "busy_text": "Please wait a few minutes and try again.",
        "unavailable_title": "Currently unavailable",
        "unavailable_text": "Setup is not possible right now. Please try again in a few minutes. Your link "
                            "remains valid.",
        "expired_session_title": "Session expired",
        "expired_session_text": "Setup took too long. Open the invitation link again; it remains valid until "
                                "your account is fully set up.",
        "hello": "Hello {name}",
        "intro": "You are now setting up your account at {customer}. This takes about five minutes. Have your "
                 "smartphone ready.",
        "account": "Your username",
        "account_or_mail": "You can sign in with your username or your email address {mail}.",
        "password_head": "Choose your password",
        "password": "New password",
        "password_repeat": "Repeat password",
        "rules_head": "Password rules",
        "rules": ("at least {min_length} characters – easiest is a sentence of several words, "
                  "e.g. \"My dog eats 3 apples!\"",
                  "three of four character types: upper case, lower case, digits, special characters",
                  "not your name or username"),
        "password_tip": "Remember this password well – or store it in your password manager. Nobody else knows "
                        "it, not even your admin.",
        "password_submit": "Set password",
        "err_mismatch": "The two passwords do not match.",
        "err_empty": "Please enter a password.",
        "err_too_short": "The password is too short: at least {min_length} characters.",
        "err_policy": "The password does not meet the rules (length, character types, or it contains your "
                      "name). Please choose another one.",
        "err_failed": "The password could not be set. Please try again; if that does not help, contact your "
                      "admin.",
        "password_done": "Your password has been set.",
        "password_already": "You have already set your password. Now set up your second factor.",
        "totp_head": "Set up your second factor",
        "totp_intro": "Every time you sign in, {customer} asks for a code from an authenticator app on your "
                      "smartphone in addition to your password. Nobody who only knows your password can get "
                      "into your account.",
        "apps_head": "1. Install an authenticator app",
        "apps": "Suitable apps include Bitwarden Authenticator, Ente Auth, Aegis (Android), Apple Passwords "
                "(iPhone, iOS 18 and later), Google Authenticator or Microsoft Authenticator.",
        "not_vault": "Do not store the code in the same password manager as your password. Otherwise the second "
                     "factor no longer protects you if someone gets into the password manager.",
        "scan_head": "2. Scan the QR code",
        "scan": "In the app, tap \"Add account\" or \"+\" and scan the QR code.",
        "manual": "Cannot scan? Type in the key:",
        "kind": "Time-based (TOTP), {digits} digits, every {period} seconds",
        "app_entry": "Entry in the app: {issuer} ({account})",
        "code_head": "3. Enter the code",
        "code": "Code from the app",
        "code_submit": "Confirm",
        "err_code": "The code is not correct. Enter the current code from the app (it changes every {period} "
                    "seconds). If it still fails, check the time on your smartphone.",
        "err_totp_failed": "The second factor could not be saved. Please try again.",
        "done_title": "All set!",
        "done_text": "Your account is ready. From now on, sign in with your username, your password and the code "
                     "from the app.",
        "links_head": "Your applications",
        "link_webmail": "Email, calendar and contacts",
        "link_cloud": "Files",
        "link_chat": "Chat",
        "link_vault": "Password manager",
        "link_sso": "Sign-in page and settings",
        "devices_head": "Set up devices",
        "devices": "Set up mail apps on your phone or PC (Thunderbird, Outlook, Apple Mail) and the Bulwark app "
                   "on the page “Devices and access” (tile on the start page, in webmail under Settings → "
                   "Devices and access).",
        "devices_cert": "So that your devices trust the internal addresses, set up the certificate once on each "
                        "device:",
        "devices_cert_link": "Set up certificate",
        "link_used": "This invitation link has now been used. You can close this page.",
        "new_tab": "opens in a new tab",
        "footer": "{customer} · Havora Workspace",
    },
}


def language(locale):
    return "de" if (locale or "de_DE")[:2] == "de" else "en"


def texts(locale):
    return TEXTS[language(locale)]
