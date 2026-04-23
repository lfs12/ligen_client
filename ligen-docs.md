# Ligen — Documentación de API

> Sistema de gestión del ciclo de vida de licencias de software.
> Base de la API: `/api`. Generado automáticamente al iniciar el servidor.

## Autenticación

| Caso | Mecanismo |
| --- | --- |
| Panel admin (web) | Cookie de sesión `ligen_session` (HttpOnly, firmada con HMAC-SHA256). Establecida tras `POST /api/auth/login`. |
| Apps cliente (validación / vinculación) | Encabezado `License-Token: <token>` (también se acepta `X-License-Token`). |
| Solicitud inicial pública | Sin autenticación. |

Las peticiones administrativas que no incluyan cookie válida responden `401 No autenticado`.

---

## 1. Endpoint de Solicitud (público)

### `POST /api/requests`

Crea una nueva solicitud de licencia. Las apps cliente o el formulario público apuntan aquí.

**Headers**: `Content-Type: application/json`

**Body**:

```json
{
  "clientName": "ACME Corp",
  "email": "ops@acme.io",
  "company": "ACME Corp S.A.",
  "deviceLimit": 5,
  "durationDays": 365,
  "notes": "Plan empresarial"
}
```

| Campo | Tipo | Obligatorio | Notas |
| --- | --- | --- | --- |
| `clientName` | string | sí | Nombre del cliente o contacto. |
| `email` | string | sí | Email del cliente. |
| `company` | string | null | no | Razón social. |
| `deviceLimit` | integer | sí | Máximo de dispositivos contratados. |
| `durationDays` | integer | sí | Duración de la licencia en días desde la activación. |
| `webhookUrl` | string | no | URL absoluta opcional. Si se envía, Ligen intentará entregar webhook al activar. |
| `notes` | string | null | no | Notas internas para el admin. |

**Respuesta `201`** — objeto `LicenseRequest` con `status: "pending"`.

---

## 2. Protocolo de Activación (webhook saliente)

Cuando un administrador presiona **Activar**, Ligen:

1. Genera la licencia: `licenseKey` (formato `LIGEN-XXXX-XXXX-XXXX-XXXX`) y `token` opaco de 24 bytes (base64url).
2. Calcula `expiresAt = now + durationDays`.
3. Encripta los datos sensibles con **AES-256-GCM** (clave derivada con SHA-256 de `LIGEN_AES_KEY` o `SESSION_SECRET`).
4. Firma el payload encriptado con **HMAC-SHA256** (`SESSION_SECRET`).
5. Si la solicitud tenía `webhookUrl`, hace `POST` al endpoint del cliente con timeout de 10 s.

Si **no** hay `webhookUrl`, la activación igualmente genera y guarda la licencia; el cliente puede recuperarla por polling del estado de solicitud.

### Encabezados enviados

| Encabezado | Valor |
| --- | --- |
| `Content-Type` | `application/json` |
| `X-Ligen-Signature` | HMAC-SHA256 hex del cuerpo `encryptedPayload` (firma de integridad). |
| `X-Ligen-License-Id` | ID numérico interno de la licencia. |
| `X-Ligen-Algo` | `aes-256-gcm` |

### Cuerpo enviado

```json
{
  "event": "license.activated",
  "encryptedPayload": {
    "algo": "aes-256-gcm",
    "iv": "<base64 12 bytes>",
    "tag": "<base64 16 bytes auth tag>",
    "ciphertext": "<base64>"
  }
}
```

### Datos contenidos (tras desencriptar)

```json
{
  "licenseId": 42,
  "licenseKey": "LIGEN-AB12-CD34-EF56-7890",
  "token": "kP9...",
  "clientName": "ACME Corp",
  "email": "ops@acme.io",
  "deviceLimit": 5,
  "issuedAt": "2026-04-22T12:00:00.000Z",
  "expiresAt": "2027-04-22T12:00:00.000Z"
}
```

### Cómo desencriptar (Node.js de referencia)

```js
import crypto from "node:crypto";

function decryptLigen(encryptedPayload, sharedKey) {
  const key = crypto.createHash("sha256").update(sharedKey).digest();
  const iv = Buffer.from(encryptedPayload.iv, "base64");
  const tag = Buffer.from(encryptedPayload.tag, "base64");
  const ct = Buffer.from(encryptedPayload.ciphertext, "base64");
  const dec = crypto.createDecipheriv("aes-256-gcm", key, iv);
  dec.setAuthTag(tag);
  const out = Buffer.concat([dec.update(ct), dec.final()]);
  return JSON.parse(out.toString("utf8"));
}

function verifySignature(encryptedPayload, signatureHeader, sharedSecret) {
  const expected = crypto
    .createHmac("sha256", sharedSecret)
    .update(JSON.stringify(encryptedPayload))
    .digest("hex");
  return crypto.timingSafeEqual(
    Buffer.from(signatureHeader, "hex"),
    Buffer.from(expected, "hex"),
  );
}
```

> El cliente debe almacenar el `token` para usarlo en validaciones posteriores. La `sharedKey` y el `sharedSecret` se acuerdan fuera de banda con el operador de Ligen.

Si el endpoint del cliente devuelve un código `>= 400` o falla, el admin puede reintentar con `POST /api/licenses/{id}/resend-webhook`.

---

## 3. Polling de estado de solicitud (cliente)

### `GET /api/requests/{id}/status?email=<email>`

Permite consultar el estado de una solicitud pública sin sesión admin. Ideal para polling automático (por ejemplo cada 5 minutos) o verificación manual.

**Respuesta `200`**:

```json
{
  "id": 123,
  "status": "active",
  "license": {
    "licenseKey": "LIGEN-AB12-CD34-EF56-7890",
    "token": "kP9...",
    "status": "active",
    "expiresAt": "2027-04-22T12:00:00.000Z",
    "issuedAt": "2026-04-22T12:00:00.000Z",
    "deviceLimit": 5
  },
  "checkedAt": "2026-04-23T12:00:00.000Z"
}
```

- Mientras la solicitud esté pendiente o rechazada, `license` será `null`.
- Cuando `status` pase a `active`, la app cliente puede guardar automáticamente `licenseKey` y `token`.

---

## 4. Endpoint de Validación (cliente)

### `GET /api/v1/license/validate`

Las apps cliente consultan el estado actual de la licencia.

**Headers**: `License-Token: <token>` (alternativa: `X-License-Token`)

**Respuesta `200`**:

```json
{
  "valid": true,
  "status": "active",
  "licenseKey": "LIGEN-AB12-CD34-EF56-7890",
  "clientName": "ACME Corp",
  "deviceLimit": 5,
  "devicesUsed": 2,
  "expiresAt": "2027-04-22T12:00:00.000Z"
}
```

`status` puede ser `active`, `revoked` o `expired`. `valid` es `true` solo si la licencia está activa y no ha vencido.

### `POST /api/v1/license/bind-device`

Vincula un dispositivo. La API lleva un conteo estricto y rechaza nuevos dispositivos cuando se alcanza el límite.

**Headers**: `License-Token: <token>` (alternativa: `X-License-Token`), `Content-Type: application/json`

**Body**:

```json
{ "deviceId": "uuid-del-dispositivo", "label": "MacBook de Ana" }
```

**Respuestas**:

| Código | Significado |
| --- | --- |
| `201` | Dispositivo vinculado por primera vez (`{ bound: true, alreadyBound: false, devicesUsed, deviceLimit }`). |
| `200` | El dispositivo ya estaba vinculado (idempotente, `alreadyBound: true`). |
| `400` | `deviceId` ausente. |
| `401` | Falta encabezado `License-Token`. |
| `403` | Licencia revocada, expirada **o** límite de dispositivos excedido. |
| `404` | Licencia no encontrada. |

---

## 5. Endpoints de administración

Todos requieren la cookie de sesión emitida por `/api/auth/login`.

| Método | Ruta | Descripción |
| --- | --- | --- |
| `POST` | `/api/auth/login` | Inicia sesión. Body: `{ "username", "password" }`. |
| `POST` | `/api/auth/logout` | Cierra sesión (respuesta `204`, sin body). |
| `GET`  | `/api/auth/me` | Devuelve el admin actual. |
| `GET`  | `/api/requests` | Lista todas las solicitudes. |
| `GET`  | `/api/requests/{id}` | Detalle de una solicitud (incluye licencia si existe). |
| `POST` | `/api/requests/{id}/activate` | Activa la solicitud, emite licencia y dispara el webhook. |
| `POST` | `/api/requests/{id}/reject` | Rechaza una solicitud pendiente. |
| `GET`  | `/api/licenses` | Lista licencias emitidas. |
| `GET`  | `/api/licenses/{id}` | Detalle de licencia con dispositivos vinculados. |
| `POST` | `/api/licenses/{id}/revoke` | Revoca una licencia activa. |
| `POST` | `/api/licenses/{id}/resend-webhook` | Reenvía el webhook encriptado al cliente. |
| `GET`  | `/api/dashboard/summary` | Contadores agregados. |
| `GET`  | `/api/dashboard/recent-activity` | Línea de tiempo de eventos recientes. |
| `GET`  | `/api/healthz` | Health check. |
| `GET`  | `/api/docs` | Devuelve este documento en Markdown crudo. |

---

## 6. Códigos de error

| Código | Cuándo |
| --- | --- |
| `400` | Datos inválidos en el cuerpo o parámetros. |
| `401` | Falta autenticación (cookie de admin o `License-Token`). |
| `403` | **Límite de dispositivos excedido**, licencia revocada o expirada. |
| `404` | Recurso no encontrado (solicitud, licencia o ruta). |
| `5xx` | Error inesperado del servidor — los detalles quedan en los logs estructurados (pino). |

Forma estándar del cuerpo de error:

```json
{ "error": "mensaje legible" }
```

---

## 7. Variables de entorno relevantes

| Variable | Uso |
| --- | --- |
| `DATABASE_URL` / `SUPABASE_DB_URL` | Conexión PostgreSQL usada por la API en runtime (se recomienda pooler de Supabase). |
| `DIRECT_URL` | Conexión directa usada para migraciones/DDL (CLI). |
| `SESSION_SECRET` | Firma de cookies y firma HMAC del webhook. |
| `LIGEN_AES_KEY` | (Opcional) Clave para AES-256-GCM. Si no se define, se deriva de `SESSION_SECRET`. |
| `LIGEN_ADMIN_USERNAME` | (Opcional) Usuario bootstrap del admin. Por defecto: `ladmin`. |
| `LIGEN_ADMIN_PASSWORD` | (Opcional) Contraseña bootstrap del admin. Si no se define, se usa `th1s*d00r.ligen2026`. |
