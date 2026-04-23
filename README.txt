========================================================
Cliente Flask para Ligen - Actualización con polling
========================================================

Este cliente usa **polling automático** en lugar de webhook.
No necesita exponer una URL pública ni configurar túneles.

1. Instalar dependencias:
   pip install -r requirements.txt

2. Configurar credenciales en .env:
   - LIGEN_API_URL: URL base de la API de Ligen
   - FLASK_SECRET_KEY: cámbiala por una clave segura

3. Ejecutar la aplicación:
   python app.py

4. Acceder a http://localhost:5000

¿Cómo funciona?
- Usted completa el formulario (webhookUrl es opcional).
- La aplicación crea la solicitud en Ligen y guarda el ID.
- Se abre una página de polling que cada 10 segundos consulta:
  GET /api/requests/{id}/status?email=...
- Cuando el administrador activa la licencia en el panel de Ligen,
  la página detecta el cambio automáticamente y guarda la licencia.
- Luego puede ver sus licencias y validar el estado.

¡No se requiere webhook!
========================================================
