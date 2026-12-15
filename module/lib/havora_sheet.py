"""Einrichtungsblatt (PDF, A4) für einen neuen Nutzer: havora-identity user sheet.

Je Nutzer eine Seite: Kunde, Anmeldeadresse bzw. Webmail, Benutzername,
Erstpasswort (falls noch gültig), TOTP als QR-Code und als Text zum
Abtippen, Kurzanleitung, Hinweis zur Vertraulichkeit. Sprache aus
customer.locale (de_*: deutsch, sonst englisch). Bausteine (Seiten,
Schriften, QR, Logo, Farben für Schwarzweißdruck) aus havora.pdf von
havora-core, wie beim Ausdruck des Wiederherstellungsschlüssels.
"""
from havora.pdf import (A4, DAEMMERUNG, GISCHT, GLUT, KUPFER, MARGIN, NACHT, SCHIEFER, Page, build, parse_logo,
                        qr_matrix, text_width, wrap)

TEXTS = {
    "de": {
        "note": "VERTRAULICH · persönlich übergeben",
        "created": "Erstellt am {date}",
        "title": "Ihr Zugang",
        "subtitle": "Einrichtungsblatt für {name}",
        "rows": ("Firma", "Name", "Benutzername", "E-Mail", "Erstpasswort", "Anmeldung", "Webmail"),
        "no_password": "Ihr bisheriges Passwort",
        "or_mail": "oder Ihre E-Mail-Adresse",
        "totp_head": "Zweiter Faktor (Authenticator-App)",
        "totp_account": "Eintrag in der App: {issuer}: {account}",
        "totp_key": "Schlüssel zum Abtippen (statt QR-Code):",
        "totp_kind": "Zeitbasiert (TOTP), {digits} Stellen, alle {period} Sekunden, {algorithm}",
        "qr": "Nur mit der Authenticator-App scannen",
        "steps_head": "So richten Sie Ihren Zugang ein",
        "step_app": "Installieren Sie eine Authenticator-App auf Ihrem Smartphone, z. B. Aegis, 2FAS, FreeOTP, "
                    "Google oder Microsoft Authenticator.",
        "step_scan": "Tippen Sie in der App auf „Konto hinzufügen“ und scannen Sie den QR-Code oben (oder tippen "
                     "Sie den Schlüssel ab). Die App zeigt danach alle {period} Sekunden einen {digits}-stelligen "
                     "Code.",
        "step_login": "Öffnen Sie {url} im Browser. Melden Sie sich mit Benutzername und Passwort an und geben Sie "
                      "dann den Code aus der App ein.",
        "step_windows": "Am Windows-Firmenrechner verlangt Windows bei der ersten Anmeldung mit dem Erstpasswort "
                        "sofort ein neues Passwort. Ab dann gilt überall das neue Passwort. Ohne Firmenrechner "
                        "nehmen Sie auf der Anmeldeseite „Passwort zurücksetzen?“; den Link bekommen Sie per Mail "
                        "(Mailprogramm, das Ihr Admin eingerichtet hat).",
        "step_password": "Legen Sie nach der ersten Anmeldung ein eigenes Passwort fest: auf {sso} unter "
                         "Einstellungen → Sicherheit → Passwort ändern. Den Bestätigungscode dafür bekommen Sie "
                         "per Mail.",
        "step_device": "Mailprogramme (Thunderbird, Handy) melden sich nicht mit Ihrem Passwort an, sondern mit "
                       "einem Geräte-Passwort: auf der Seite „Geräte und Zugänge“ (Kachel auf der Startseite) "
                       "für jedes Gerät eines anlegen.",
        "warn": ("Vertraulich behandeln: Dieses Blatt enthält Ihre Zugangsdaten. Nicht fotografieren, nicht "
                 "weitergeben und nach der Einrichtung vernichten (Aktenvernichter).",
                 "Empfehlung: Richten Sie den zweiten Faktor später selbst neu ein (Einstellungen der "
                 "Anmeldeseite); dann kennt den Schlüssel niemand außer Ihnen."),
        "cert": "Zertifikat",
        "cert_fp": "SHA-256",
        "cert_internal": "(vor der Anmeldung einrichten)",
        "cert_public": "(bei Zertifikatswarnung)",
        "footer": "Havora Workspace · {customer} · Einrichtungsblatt für {account}",
    },
    "en": {
        "note": "CONFIDENTIAL · hand over in person",
        "created": "Created {date}",
        "title": "Your account",
        "subtitle": "Setup sheet for {name}",
        "rows": ("Company", "Name", "Username", "Email", "Initial password", "Sign-in", "Webmail"),
        "no_password": "your current password",
        "or_mail": "or your email address",
        "totp_head": "Second factor (authenticator app)",
        "totp_account": "Entry in the app: {issuer}: {account}",
        "totp_key": "Key for manual entry (instead of the QR code):",
        "totp_kind": "Time-based (TOTP), {digits} digits, every {period} seconds, {algorithm}",
        "qr": "Scan with the authenticator app only",
        "steps_head": "How to set up your account",
        "step_app": "Install an authenticator app on your smartphone, e.g. Aegis, 2FAS, FreeOTP, Google or "
                    "Microsoft Authenticator.",
        "step_scan": "In the app, tap \"Add account\" and scan the QR code above (or type in the key). The app then "
                     "shows a {digits}-digit code every {period} seconds.",
        "step_login": "Open {url} in your browser. Sign in with your username and password, then enter the code "
                      "from the app.",
        "step_windows": "On a company Windows PC, Windows asks for a new password right at the first sign-in with "
                        "the initial password. From then on the new password applies everywhere. Without a "
                        "company PC, use \"Reset password?\" on the sign-in page; the link comes by email (mail "
                        "app set up by your admin).",
        "step_password": "After the first sign-in, choose your own password: on {sso} under Settings → Security "
                         "→ Change password. The confirmation code comes by email.",
        "step_device": "Mail apps (Thunderbird, phone) do not use your password but a device password: on the page "
                       "“Devices and access” (tile on the start page), create one for each device.",
        "warn": ("Keep confidential: this sheet contains your credentials. Do not photograph or pass it on, and "
                 "shred it after setup.",
                 "Recommendation: set up your second factor again yourself later (sign-in page settings); then "
                 "nobody but you knows the key."),
        "cert": "Certificate",
        "cert_fp": "SHA-256",
        "cert_internal": "(set up before signing in)",
        "cert_public": "(if the browser warns)",
        "footer": "Havora Workspace · {customer} · setup sheet for {account}",
    },
}


def language(locale):
    return "de" if (locale or "de_DE")[:2] == "de" else "en"


def secret_lines(secret, per_line=7):
    """Schlüssel in Vierergruppen, höchstens per_line Gruppen je Zeile."""
    groups = [secret[i:i + 4] for i in range(0, len(secret), 4)]
    return [" ".join(groups[i:i + per_line]) for i in range(0, len(groups), per_line)]


def render(sheets, logo_png=None):
    """PDF-Bytes, eine Seite je Nutzer.

    sheets: Liste von dicts mit customer, display_name, account, email,
    password (None: nicht mehr gültig), sso_url, webmail_url (None ohne
    havora-mail), must_change (bool), uri (otpauth für den QR-Code), totp
    (parse_uri), issuer, date, locale, cert (None oder dict mit url, mode
    public|internal, fingerprint: Seite „Zertifikat einrichten“ von
    havora-pki).
    """
    logo = parse_logo(logo_png)
    pages = [_page(sheet, logo) for sheet in sheets]
    title = "Einrichtungsblatt" if language(sheets[0].get("locale")) == "de" else "Setup sheet"
    return build(pages, logo, title=title)


def _page(s, logo):
    t = TEXTS[language(s.get("locale"))]
    page = Page()
    left, right = MARGIN, A4[0] - MARGIN
    width = right - left
    # Kopf: Logo bzw. Wortmarke, rechts Vermerk und Datum
    if logo:
        h = 34.0
        page.image(left, MARGIN, h * logo[0] / logo[1], h)
    else:
        page.text(left, MARGIN + 22, "Havora Workspace", 18, "F2", DAEMMERUNG)
    page.text(right - text_width(t["note"], 8, "F2"), MARGIN + 12, t["note"], 8, "F2", KUPFER)
    created = t["created"].format(date=s["date"])
    page.text(right - text_width(created, 8), MARGIN + 24, created, 8, "F1", SCHIEFER)

    y = MARGIN + 68
    page.text(left, y, t["title"], 22, "F2", NACHT)
    y += 18
    for line in wrap(t["subtitle"].format(name=s["display_name"]), 11, width):
        page.text(left, y, line, 11, "F1", SCHIEFER)
        y += 14

    # Angaben
    y += 10
    labels = t["rows"]
    rows = [(labels[0], s.get("customer"), "F1"), (labels[1], s.get("display_name"), "F1"),
            (labels[2], s["account"], "F4"), (labels[3], s.get("email"), "F1"),
            (labels[4], s.get("password") or t["no_password"], "F4" if s.get("password") else "F1"),
            (labels[5], s["sso_url"], "F1"), (labels[6], s.get("webmail_url"), "F1")]
    label_width = 105
    for label, value, font in rows:
        if not value:
            continue
        page.text(left, y, label, 9, "F1", SCHIEFER)
        size = 12 if font == "F4" else 10.5
        page.text(left + label_width, y, str(value)[:64], size, font, NACHT)
        if label == labels[2] and s.get("email"):
            page.text(left + label_width + text_width(s["account"], size, font) + 8, y, f"({t['or_mail']})",
                      8.5, "F1", SCHIEFER)
        y += 17 if font == "F4" else 15
    # Seite „Zertifikat einrichten“ (havora-pki): Adresse und Fingerabdruck
    # zum Vergleichen; die Seite erklärt alles Weitere. Platz schaffen die
    # engeren Abstände um den TOTP-Kasten
    cert = s.get("cert")
    if cert:
        page.text(left, y, t["cert"], 9, "F1", SCHIEFER)
        url = cert["url"][:64]
        page.text(left + label_width, y, url, 10.5, "F1", NACHT)
        hint = t["cert_internal" if cert["mode"] == "internal" else "cert_public"]
        if text_width(url, 10.5) + 8 + text_width(hint, 8.5) <= width - label_width:
            page.text(left + label_width + text_width(url, 10.5) + 8, y, hint, 8.5, "F1", SCHIEFER)
        y += 12
        pairs = [cert["fingerprint"][i:i + 2].upper() for i in range(0, 64, 2)]
        page.text(left, y + 1, t["cert_fp"], 7.5, "F1", SCHIEFER)
        for half in (pairs[:16], pairs[16:]):
            page.text(left + label_width, y, ":".join(half), 8, "F4", NACHT)
            y += 10.5
        y += 2

    # TOTP: QR rechts, Text links
    totp = s["totp"]
    y += 4 if cert else 8
    box_h = 170.0
    page.rect(left, y, width, box_h, fill=GISCHT, radius=8)
    qr_size = 128.0
    qx = right - qr_size - 18
    page.rect(qx - 6, y + 12, qr_size + 12, qr_size + 12, fill=(1, 1, 1))
    page.qr(qx, y + 18, qr_size, qr_matrix(s["uri"]))
    page.text(qx + qr_size / 2 - text_width(t["qr"], 7) / 2, y + qr_size + 34, t["qr"], 7, "F1", SCHIEFER)
    cx = left + 18
    text_w = qx - 12 - cx
    page.text(cx, y + 24, t["totp_head"], 11, "F2", DAEMMERUNG)
    ty = y + 42
    for line in wrap(t["totp_account"].format(issuer=s["issuer"], account=s["account"]), 9, text_w):
        page.text(cx, ty, line, 9, "F1", NACHT)
        ty += 12
    ty += 8
    page.text(cx, ty, t["totp_key"], 8.5, "F1", SCHIEFER)
    ty += 18
    for line in secret_lines(totp["secret"], 5):
        page.text(cx, ty, line, 12.5, "F4", NACHT)
        ty += 17
    page.text(cx, y + box_h - 14, t["totp_kind"].format(**totp), 7.5, "F1", SCHIEFER)
    y += box_h + (14 if cert else 22)

    # Kurzanleitung
    page.text(left, y, t["steps_head"], 12.5, "F2", DAEMMERUNG)
    y += 18
    url = s.get("webmail_url") or s["sso_url"]
    steps = [t["step_app"], t["step_scan"].format(**totp)]
    # Mit ausstehendem Wechsel zuerst das neue Passwort (Windows), dann anmelden
    if s.get("must_change"):
        steps += [t["step_windows"], t["step_login"].format(url=url)]
    else:
        steps += [t["step_login"].format(url=url), t["step_password"].format(sso=s["sso_url"])]
    if s.get("webmail_url"):
        steps.append(t["step_device"])
    for n, step in enumerate(steps, 1):
        page.text(left, y, f"{n}.", 10, "F2", DAEMMERUNG)
        for line in wrap(step, 10, width - 16):
            page.text(left + 16, y, line, 10)
            y += 13.5
        y += 4
    # Hinweis Vertraulichkeit
    y += 6
    lines = [wrap(text, 9.5, width - 36) for text in t["warn"]]
    box = 16 + sum(len(ls) for ls in lines) * 12.5 + 6 * (len(lines) - 1) + 8
    page.rect(left, y, width, box, stroke=GLUT, width=1.2, radius=6)
    page.text(left + 12, y + 17, "!", 15, "F2", KUPFER)
    ty = y + 17
    for ls in lines:
        for line in ls:
            page.text(left + 28, ty, line, 9.5, "F1", NACHT)
            ty += 12.5
        ty += 6

    footer = t["footer"].format(customer=s.get("customer") or "", account=s["account"])
    page.text(left, A4[1] - 30, footer, 7.5, "F1", SCHIEFER)
    return page


INVITE_TEXTS = {
    "de": {
        "note": "PERSÖNLICH · nur für {name}",
        "title": "Ihre Einladung",
        "subtitle": "Zugang zu {customer} für {name}",
        "rows": ("Firma", "Name", "Benutzername", "E-Mail", "Gültig bis"),
        "or_mail": "oder Ihre E-Mail-Adresse",
        "link_head": "Ihr Einladungslink",
        "link_text": "Öffnen Sie den Link im Browser – am einfachsten scannen Sie den QR-Code mit der Kamera "
                     "Ihres Smartphones. Der Link gilt nur einmal.",
        "qr": "Mit der Kamera scannen",
        "steps_head": "So geht es weiter",
        "steps": ("Link öffnen (QR-Code scannen oder abtippen).",
                  "Eigenes Passwort festlegen: mindestens 12 Zeichen, am besten ein Satz aus mehreren Wörtern.",
                  "Authenticator-App auf dem Smartphone installieren (z. B. Bitwarden Authenticator, Ente Auth, "
                  "Aegis, Apple Passwörter, Google oder Microsoft Authenticator) und den QR-Code auf der Seite "
                  "scannen. Den Code nicht im selben Passwortsafe wie das Passwort speichern.",
                  "Code aus der App eingeben – fertig. Die Seite zeigt Ihnen danach die Links zu E-Mail, Dateien "
                  "und Ihren weiteren Anwendungen."),
        "warn": ("Vertraulich behandeln: Wer diesen Link hat, kann Ihr Konto einrichten. Nicht weitergeben, "
                 "nach der Einrichtung vernichten.",
                 "Funktioniert der Link nicht mehr (abgelaufen oder schon benutzt), bitten Sie Ihren Admin um "
                 "eine neue Einladung."),
        "footer": "Havora Workspace · {customer} · Einladung für {account}",
    },
    "en": {
        "note": "PERSONAL · for {name} only",
        "title": "Your invitation",
        "subtitle": "Access to {customer} for {name}",
        "rows": ("Company", "Name", "Username", "Email", "Valid until"),
        "or_mail": "or your email address",
        "link_head": "Your invitation link",
        "link_text": "Open the link in your browser – the easiest way is to scan the QR code with your "
                     "smartphone camera. The link works only once.",
        "qr": "Scan with your camera",
        "steps_head": "Next steps",
        "steps": ("Open the link (scan the QR code or type it in).",
                  "Choose your own password: at least 12 characters, ideally a sentence of several words.",
                  "Install an authenticator app on your smartphone (e.g. Bitwarden Authenticator, Ente Auth, "
                  "Aegis, Apple Passwords, Google or Microsoft Authenticator) and scan the QR code shown on the "
                  "page. Do not store the code in the same password manager as your password.",
                  "Enter the code from the app – done. The page then shows links to email, files and your "
                  "other applications."),
        "warn": ("Keep confidential: anyone with this link can set up your account. Do not pass it on, shred "
                 "it after setup.",
                 "If the link no longer works (expired or already used), ask your admin for a new invitation."),
        "footer": "Havora Workspace · {customer} · invitation for {account}",
    },
}


def render_invite(invites, logo_png=None):
    """PDF-Bytes, eine Seite je Einladung (havora-identity user invite -o).

    invites: Liste von dicts mit customer, display_name, account, email,
    url (Einladungslink), until (Text), date, locale.
    """
    logo = parse_logo(logo_png)
    pages = [_invite_page(i, logo) for i in invites]
    title = "Einladung" if language(invites[0].get("locale")) == "de" else "Invitation"
    return build(pages, logo, title=title)


def _invite_page(s, logo):
    t = INVITE_TEXTS[language(s.get("locale"))]
    page = Page()
    left, right = MARGIN, A4[0] - MARGIN
    width = right - left
    if logo:
        h = 34.0
        page.image(left, MARGIN, h * logo[0] / logo[1], h)
    else:
        page.text(left, MARGIN + 22, "Havora Workspace", 18, "F2", DAEMMERUNG)
    note = t["note"].format(name=s["display_name"])
    page.text(right - text_width(note, 8, "F2"), MARGIN + 12, note, 8, "F2", KUPFER)
    created = TEXTS[language(s.get("locale"))]["created"].format(date=s["date"])
    page.text(right - text_width(created, 8), MARGIN + 24, created, 8, "F1", SCHIEFER)

    y = MARGIN + 68
    page.text(left, y, t["title"], 22, "F2", NACHT)
    y += 18
    for line in wrap(t["subtitle"].format(customer=s.get("customer") or "", name=s["display_name"]), 11, width):
        page.text(left, y, line, 11, "F1", SCHIEFER)
        y += 14

    y += 10
    labels = t["rows"]
    rows = [(labels[0], s.get("customer"), "F1"), (labels[1], s.get("display_name"), "F1"),
            (labels[2], s["account"], "F4"), (labels[3], s.get("email"), "F1"), (labels[4], s["until"], "F2")]
    label_width = 105
    for label, value, font in rows:
        if not value:
            continue
        page.text(left, y, label, 9, "F1", SCHIEFER)
        size = 12 if font == "F4" else 10.5
        page.text(left + label_width, y, str(value)[:64], size, font, NACHT)
        if label == labels[2] and s.get("email"):
            page.text(left + label_width + text_width(s["account"], size, font) + 8, y, f"({t['or_mail']})",
                      8.5, "F1", SCHIEFER)
        y += 17 if font == "F4" else 15

    # Link: QR rechts, Text links
    y += 8
    box_h = 170.0
    page.rect(left, y, width, box_h, fill=GISCHT, radius=8)
    qr_size = 128.0
    qx = right - qr_size - 18
    page.rect(qx - 6, y + 12, qr_size + 12, qr_size + 12, fill=(1, 1, 1))
    page.qr(qx, y + 18, qr_size, qr_matrix(s["url"]))
    page.text(qx + qr_size / 2 - text_width(t["qr"], 7) / 2, y + qr_size + 34, t["qr"], 7, "F1", SCHIEFER)
    cx = left + 18
    text_w = qx - 12 - cx
    page.text(cx, y + 24, t["link_head"], 11, "F2", DAEMMERUNG)
    ty = y + 42
    for line in wrap(t["link_text"], 9, text_w):
        page.text(cx, ty, line, 9, "F1", NACHT)
        ty += 12
    ty += 8
    # Link in Stücken zum Abtippen (Monospace)
    url = s["url"]
    per_line = max(10, int(text_w // (9.5 * 0.6)))
    for i in range(0, len(url), per_line):
        page.text(cx, ty, url[i:i + per_line], 9.5, "F4", NACHT)
        ty += 13
    y += box_h + 22

    page.text(left, y, t["steps_head"], 12.5, "F2", DAEMMERUNG)
    y += 18
    for n, step in enumerate(t["steps"], 1):
        page.text(left, y, f"{n}.", 10, "F2", DAEMMERUNG)
        for line in wrap(step, 10, width - 16):
            page.text(left + 16, y, line, 10)
            y += 13.5
        y += 4

    y += 6
    lines = [wrap(text, 9.5, width - 36) for text in t["warn"]]
    box = 16 + sum(len(ls) for ls in lines) * 12.5 + 6 * (len(lines) - 1) + 8
    page.rect(left, y, width, box, stroke=GLUT, width=1.2, radius=6)
    page.text(left + 12, y + 17, "!", 15, "F2", KUPFER)
    ty = y + 17
    for ls in lines:
        for line in ls:
            page.text(left + 28, ty, line, 9.5, "F1", NACHT)
            ty += 12.5
        ty += 6

    footer = t["footer"].format(customer=s.get("customer") or "", account=s["account"])
    page.text(left, A4[1] - 30, footer, 7.5, "F1", SCHIEFER)
    return page
