# CIE Mac

App nativa Apple Silicon per usare la Carta d'Identità Elettronica con il lettore. Non ufficiale. Il protocollo della carta deriva da [italia/cie-middleware-macos](https://github.com/italia/cie-middleware-macos) (BSD-3, vedi `LICENSE-originale.txt`).

## Compilare e installare

    ./scripts/build.sh --install

Servono un Mac Apple Silicon, Xcode e OpenSSL di Homebrew (`brew install openssl@3`). Provata solo con macOS 27.3. L'app finisce in `~/Applications/CIE Mac.app`, con firma locale (ad hoc): non serve un account sviluppatore, ma vale per il Mac che la compila.

## Usare

1. Appoggia la carta sul lettore, apri CIE Mac e abbinala con le 8 cifre del PIN. **Dopo 3 PIN sbagliati la carta si blocca** e serve il PUK.
2. Se l'app lo chiede, solleva la carta e riappoggiala.
3. Nel sito scegli l'accesso con CIE da computer, in una finestra normale (non in incognito), e inserisci le ultime 4 cifre del PIN.

Con una carta vera sono stati provati abbinamento, firma e accesso da Chrome. Safari, Firefox, cambio PIN e sblocco sono stati provati solo con la carta simulata.

## Parti

- `core/`: protocollo della carta, accesso al lettore, abbinamento
- `token/`: estensione CryptoTokenKit per Safari e Chrome
- `pkcs11/`: modulo per Firefox
- `app/`: interfaccia
- `test/`: CIE simulata e test (`./scripts/test.sh`)

## Dati salvati

`~/Library/Application Support/CIE Mac/Carte/`, leggibile solo dall'utente: nome in chiaro; certificato e prime 4 cifre del PIN cifrati con una chiave che si ricava dalla carta.

## Limiti

- La carta firma solo con RSA PKCS#1 v1.5: niente RSA-PSS, quindi niente autenticazione con siti che accettano solo TLS 1.3.
- Non inclusi: firma di documenti PDF e P7M, controllo di autenticità della carta (SOD), lettori con tastierino.

## Byte sbagliati dal lettore

Con un lettore GHI NC001 e una CIE NXP circa il 3% delle risposte arriva con un byte sbagliato. Per questo le letture in chiaro valgono solo quando due copie coincidono, nelle risposte cifrate il byte errato si individua e corregge con il MAC, e ogni firma si controlla con il certificato.

## Disinstallare

    pluginkit -r "$HOME/Applications/CIE Mac.app/Contents/PlugIns/CIEToken.appex"
    rm -r "$HOME/Applications/CIE Mac.app" "$HOME/Library/Application Support/CIE Mac"
