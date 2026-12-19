# 0003: Passkeys för webbgränssnittet

Datum: 2026-12-19 · Status: accepterad (Claes valde passkeys 2026-12-19)

## Bakgrund
Webbgränssnittet skyddas av ett lösenord. Claes ville logga in med digitala credentials i stället.

## Beslut
- **Passkeys (WebAuthn)** med [go-webauthn](https://github.com/go-webauthn/webauthn). En användare, inget användarnamn: nyckeln identifierar användaren (`residentKey: required`), och PIN eller biometri krävs (`userVerification: required`).
- Nycklarna sparas i `/var/lib/socd/web-passkeys.json` och läses om vid varje inloggning, så `socd web-passkey remove` gäller direkt.
- Lösenordet finns kvar som reserv. `-web-password-login=false` stänger av det, men bara så länge minst en passkey finns, så att det inte går att låsa ute sig.
- Passkeys kräver ett värdnamn och ett certifikat som webbläsaren litar på. Det fås genom en omvänd proxy (Caddy) med Let's Encrypt, som bara släpper in adresser från det lokala nätet.

## Alternativ
- **Klientcertifikat (mTLS):** minst kod, eftersom socd redan har en egen CA, men krångligt att installera på mobilen.
- **EU:s identitetsplånbok via Digital Credentials API:** bevisar identitet, inte inloggning i ett eget system. Kräver en OpenID4VP-verifierare, förtroendelistor och registrering som förlitande part, och plånboken är inte allmänt tillgänglig än.

## Konsekvenser
- CSP tillåter nu skript från socd självt (`script-src 'self'`), för `static/passkey.js`. Inga inline-skript.
- Bakom proxyn läser socd klientens adress från `X-Forwarded-For`, men bara från adresser i `-web-trusted-proxies`.
- Byts värdnamnet slutar registrerade passkeys att fungera och måste registreras om.
