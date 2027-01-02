# Código 2FA

Generador de códigos 2FA (TOTP) que funciona en el navegador. La página pública calcula los códigos en tu dispositivo.

**Sitio público (GitHub Pages):** https://gen33-code.github.io/codigo-2fa/

El mismo código puede publicarse en Netlify para usar el backend: enlaces privados revocables, panel `/admin` y registro de consultas.

## Qué hace la página pública

- Pega una clave Base32 o un enlace `otpauth://totp/…`.
- Muestra el código, la cuenta regresiva y un botón para copiar.
- Permite tener varias cuentas a la vez, solo en el navegador.
- Por defecto **no guarda** las claves. Si marcas “Recordar las claves en este navegador”, se escriben en `localStorage` de ese dispositivo.
- Permite escanear un código QR con la cámara o subir una imagen.
- Calcula los tokens con la Web Crypto API, según RFC 6238 (SHA-1, SHA-256 o SHA-512).
- Se puede instalar como aplicación (PWA) y, después de la primera carga, sigue generando códigos sin conexión.

Esta herramienta no sustituye guardar las claves de respaldo en un gestor de contraseñas.

## Aplicación Android (APK, sin conexión)

Hay una app Android llamada **Código 2FA**. Empaqueta el generador dentro del APK, así que funciona **sin internet**: no pide permiso de red y no envía la clave a ningún servidor.

Descarga el APK desde las releases del repositorio:

https://github.com/gen33-code/codigo-2fa/releases

### Cómo instalarla

1. En el teléfono, abre el enlace de la release y descarga `codigo-2fa-1.0.1.apk` (o el archivo `.apk` de la versión más reciente). Si tenías la v1.0.0, desinstálala antes: esa primera APK se firmó con una clave temporal distinta.
2. Ábrelo. Si Android lo pide, permite instalar aplicaciones de orígenes desconocidos para el navegador o el administrador de archivos.
3. Abre **Código 2FA**.
4. Pega una clave Base32 o un enlace `otpauth://`, o escanea un QR con la cámara / una imagen.
5. Puedes tener varias cuentas. En la app, la opción de recordar las claves viene activada para que sigan en el teléfono; puedes desmarcarla.
6. El permiso de cámara solo se pide si pulsas **Escanear QR**. También puedes subir una foto del QR.

Los enlaces privados y el panel `/admin` necesitan el backend de Netlify. En la app no están disponibles: el generador local sí funciona.

### Compilar el APK

Hace falta JDK 17+ y el SDK de Android (API 35):

```bash
python3 -m pip install pillow
python3 scripts/make-android-icons.py
node scripts/prepare-android-assets.mjs
cd android
./gradlew assembleRelease
```

El APK queda en `android/app/build/outputs/apk/release/app-release.apk`. La tarea `assembleRelease` exige las variables de firma (`CODIGO2FA_STORE_FILE`, `CODIGO2FA_STORE_PASSWORD`, `CODIGO2FA_KEY_ALIAS` y `CODIGO2FA_KEY_PASSWORD`); no firma con la clave de depuración.

### Firma y actualizaciones

Para que una versión nueva se instale encima de la anterior, todas las APK tienen que firmarse con **la misma clave**. El workflow de GitHub Actions exige estos secretos del repositorio:

- `ANDROID_KEYSTORE_BASE64`: el archivo `.jks` o `.keystore` codificado en Base64
- `ANDROID_KEYSTORE_PASSWORD`
- `ANDROID_KEY_ALIAS`
- `ANDROID_KEY_PASSWORD`

Si falta cualquiera de esos secretos, el workflow **falla**. No genera una clave temporal ni publica un APK firmado de otra forma. Una release firmada con otra clave **no** se podrá actualizar encima: habría que desinstalar la app (y se pierden las claves guardadas). No subas el keystore ni las contraseñas al repositorio.

La v1.0.0 se firmó con una clave efímera. Hay que desinstalarla antes de instalar v1.0.1 o posterior. A partir de v1.0.1 las releases usan la clave permanente.

En GitHub: Settings → Secrets and variables → Actions. Conserva el `.jks` y las contraseñas en un lugar seguro: si se pierden, no habrá más actualizaciones.

El workflow **Android APK** compila en pull requests y en `main`. Publica un GitHub Release con el APK cuando hay una etiqueta `v*` o cuando se lanza a mano (`workflow_dispatch`).

## Compartir un código

Puedes generar un enlace para que otra persona vea el código en vivo. El secreto viaja en el fragmento de la URL (`#k=...`), no en la query, y no se envía al servidor.

**Ese enlace contiene la clave secreta** y queda en el historial del navegador. Compártelo solo con quien corresponda.

Ejemplo: `https://gen33-code.github.io/codigo-2fa/#k=JBSWY3DPEHPK3PXP`

## Backend en Netlify

GitHub Pages solo sirve archivos estáticos. Los enlaces privados (`/c/<id>` o `?id=`) y el panel de administración necesitan el despliegue de Netlify, con Functions y Blobs.

En GitHub Pages esas funciones muestran un mensaje claro y no intentan adivinar un servidor.

### Qué guarda el backend

La página pública no envía la clave. El backend de enlaces privados **sí guarda**:

- la clave secreta **cifrada** con AES-GCM (`SECRETS_KEY`);
- metadatos del enlace (nombre, nota, caducidad, si está activo);
- un registro de consultas con IP, ubicación aproximada y dispositivo.

No es cierto que el servidor “no guarde claves” cuando usas enlaces privados. El cifrado reduce el riesgo si alguien lee el almacén, pero quien tenga `SECRETS_KEY` y los blobs puede recuperar las claves.

Los enlaces privados caducan solos (7 días por defecto, entre 1 y 90). Las consultas a `/api/code` tienen límite de frecuencia.

### Variables de entorno (Netlify)

Configúralas en Site settings → Environment variables, con alcance Functions:

| Variable | Obligatoria | Uso |
| --- | --- | --- |
| `ADMIN_PASSWORD` | Sí | Contraseña del panel. Ya no se puede crear desde el navegador. |
| `SECRETS_KEY` | Sí | Clave AES-256. Usa 64 caracteres hexadecimales (`openssl rand -hex 32`). |
| `SESSION_SECRET` | Recomendada | Firma de la cookie de sesión del panel. |

Sin `ADMIN_PASSWORD` el panel queda cerrado. Sin `SECRETS_KEY` no se pueden crear ni leer enlaces privados.

### Panel de administración

1. Publica el sitio en Netlify (el `netlify.toml` ya define build, Functions y redirecciones).
2. Define las variables de entorno y vuelve a desplegar.
3. Abre `/admin` e inicia sesión con `ADMIN_PASSWORD`.

Desde el panel puedes crear enlaces, revocarlos, ver consultas y bloquear IPs.

## Uso local

Instala dependencias y sirve la carpeta:

```bash
npm ci
python3 -m http.server 8080
```

Luego abre `http://localhost:8080`.

Para probar Functions y Blobs en local hace falta Netlify CLI (`netlify dev`) y las variables de entorno anteriores.

## Pruebas

```bash
npm ci
npm test
```

Las pruebas cubren TOTP (RFC 6238), el backend, el cifrado de claves y el parseo estricto de `digits`/`period`. La comparación opcional con pyotp:

```bash
python3 tests/compare-pyotp.py
```

(`compare-pyotp.py` necesita que `tests/totp-test.mjs` haya escrito `tests/node-results.json`.)

## GitHub Pages y CI

El workflow de CI instala dependencias y ejecuta `npm test` en pushes y pull requests.

El workflow de Pages publica el sitio estático **después** de que pasen las pruebas. En GitHub: Settings → Pages → Source: **GitHub Actions**. Si Pages sigue desplegando desde la rama `main`, GitHub puede publicar el sitio sin esperar a ese workflow.

## Dominio propio

Si más adelante quieres un dominio personalizado, se puede apuntar a GitHub Pages o a Netlify, según uses solo el generador o también el backend.

## Licencia

MIT. La librería `vendor/jsQR.js` conserva su propia licencia Apache-2.0 / licenciadores originales.
