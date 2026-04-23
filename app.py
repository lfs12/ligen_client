import os
import json
import base64
import hmac
import hashlib
import requests
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from dotenv import load_dotenv
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY', 'dev-secret-key-change-in-production')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///ligen_client.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# Configuración de Ligen
LIGEN_API_BASE = os.getenv('LIGEN_API_URL', 'http://localhost:5175/api')

def build_ligen_url(path):
    return LIGEN_API_BASE.rstrip('/') + '/' + path.lstrip('/')
LIGEN_SHARED_KEY = os.getenv('LIGEN_SHARED_KEY', os.getenv('LIGEN_AES_KEY', os.getenv('SESSION_SECRET', '')))
LIGEN_SHARED_SECRET = os.getenv('LIGEN_SHARED_SECRET', os.getenv('SESSION_SECRET', ''))


def _parse_api_error(resp, fallback='Error desconocido'):
    try:
        return resp.json().get('error', fallback)
    except Exception:
        return fallback


def _parse_iso_datetime(value):
    if not value:
        return None
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def _save_or_get_license(license_data, source_request=None, ligen_license_id=None):
    token = license_data.get('token')
    if not token:
        raise ValueError('La licencia no incluye token')

    existing = License.query.filter_by(token=token).first()
    if existing:
        return existing, False

    resolved_ligen_id = ligen_license_id or license_data.get('licenseId')
    new_lic = License(
        license_key=license_data['licenseKey'],
        token=token,
        ligen_license_id=resolved_ligen_id,
        client_name=license_data.get('clientName') or (source_request.client_name if source_request else None),
        email=license_data.get('email') or (source_request.email if source_request else None),
        device_limit=license_data.get('deviceLimit'),
        issued_at=_parse_iso_datetime(license_data.get('issuedAt')),
        expires_at=_parse_iso_datetime(license_data.get('expiresAt')),
        request_id=source_request.id if source_request else None
    )
    db.session.add(new_lic)
    if source_request:
        source_request.status = 'activated'
    db.session.commit()
    return new_lic, True


def _fetch_ligen_request_status(req):
    # Debe coincidir con el email guardado en la solicitud de Ligen (normalizado).
    email = (req.email or '').strip().lower()
    if not email:
        return None, 400, 'La solicitud no tiene email asociado; no se puede consultar estado en Ligen.', None
    if req.ligen_request_id is None:
        return None, 400, 'La solicitud no tiene ID de Ligen asociado.', None

    status_url = build_ligen_url(f'requests/{req.ligen_request_id}/status')
    resp = requests.post(
        status_url,
        json={'email': email},
        headers={'Content-Type': 'application/json'},
        timeout=10
    )
    request_url = resp.request.url
    if resp.status_code != 200:
        error_msg = _parse_api_error(resp, f'Ligen respondió con {resp.status_code}')
        return None, resp.status_code, error_msg, request_url

    status_data = resp.json()
    req.status = status_data.get('status') or req.status
    if status_data.get('status') == 'active' and status_data.get('license'):
        lic_info = status_data['license']
        _, just_stored = _save_or_get_license(
            lic_info,
            source_request=req,
            ligen_license_id=lic_info.get('id')  # id real de la licencia
        )
        status_data['just_stored'] = just_stored
    else:
        db.session.commit()
    return status_data, 200, None, request_url


def _verify_webhook_signature(encrypted_payload, signature_header):
    if not LIGEN_SHARED_SECRET or not signature_header:
        return False
    expected = hmac.new(
        LIGEN_SHARED_SECRET.encode('utf-8'),
        json.dumps(encrypted_payload, separators=(',', ':')).encode('utf-8'),
        hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip().lower())


def _decrypt_webhook_payload(encrypted_payload):
    if not LIGEN_SHARED_KEY:
        raise ValueError('Falta LIGEN_SHARED_KEY (o LIGEN_AES_KEY/SESSION_SECRET)')

    iv = base64.b64decode(encrypted_payload['iv'])
    tag = base64.b64decode(encrypted_payload['tag'])
    ciphertext = base64.b64decode(encrypted_payload['ciphertext'])
    key = hashlib.sha256(LIGEN_SHARED_KEY.encode('utf-8')).digest()
    plaintext = AESGCM(key).decrypt(iv, ciphertext + tag, None)
    return json.loads(plaintext.decode('utf-8'))

# ---------- Modelos ----------
class LicenseRequest(db.Model):
    __tablename__ = 'license_requests'
    id = db.Column(db.Integer, primary_key=True)
    client_name = db.Column(db.String(200), nullable=False)
    email = db.Column(db.String(200), nullable=False)
    company = db.Column(db.String(200))
    device_limit = db.Column(db.Integer, nullable=False)
    duration_days = db.Column(db.Integer, nullable=False)
    webhook_url = db.Column(db.String(500), nullable=True)
    notes = db.Column(db.Text)
    ligen_request_id = db.Column(db.Integer)   # ID devuelto por Ligen
    status = db.Column(db.String(50), default='pending')  # pending, activated, rejected
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class License(db.Model):
    __tablename__ = 'licenses'
    id = db.Column(db.Integer, primary_key=True)
    license_key = db.Column(db.String(100), unique=True, nullable=False)
    token = db.Column(db.String(200), unique=True, nullable=False)
    ligen_license_id = db.Column(db.Integer, unique=True)
    client_name = db.Column(db.String(200))
    email = db.Column(db.String(200))
    device_limit = db.Column(db.Integer)
    issued_at = db.Column(db.DateTime)
    expires_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    request_id = db.Column(db.Integer, db.ForeignKey('license_requests.id'), nullable=True)

with app.app_context():
    db.create_all()

# ---------- Rutas ----------
@app.route('/')
def index():
    return redirect(url_for('request_form'))

@app.route('/request')
def request_form():
    return render_template('request_form.html')

@app.route('/sent-requests')
def sent_requests():
    requests_data = LicenseRequest.query.order_by(LicenseRequest.created_at.desc()).all()
    return render_template('sent_requests.html', requests_data=requests_data)

@app.route('/requests', methods=['POST'])
def submit_request():
    client_name = (request.form.get('clientName') or '').strip()
    email = (request.form.get('email') or '').strip().lower()
    device_limit_raw = (request.form.get('deviceLimit') or '').strip()
    duration_days_raw = (request.form.get('durationDays') or '').strip()
    company = (request.form.get('company') or '').strip() or None
    notes = (request.form.get('notes') or '').strip() or None
    webhook_url_input = (request.form.get('webhookUrl') or '').strip()

    if not client_name or not email or not device_limit_raw or not duration_days_raw:
        flash('Faltan campos requeridos: clientName, email, deviceLimit y durationDays.', 'warning')
        return redirect(url_for('request_form'))

    try:
        device_limit = int(device_limit_raw)
        duration_days = int(duration_days_raw)
    except ValueError:
        flash('deviceLimit y durationDays deben ser números enteros.', 'warning')
        return redirect(url_for('request_form'))

    data = {
        'clientName': client_name,
        'email': email,
        'deviceLimit': device_limit,
        'durationDays': duration_days,
    }
    if company:
        data['company'] = company
    if notes:
        data['notes'] = notes
    # La API de Ligen puede exigir webhookUrl como string.
    # Si no llega desde el formulario, usamos la URL pública local del webhook.
    webhook_url = webhook_url_input
    if not webhook_url or webhook_url.lower() in {'undefined', 'null'}:
        webhook_url = url_for('webhook_license_activated', _external=True)
    data['webhookUrl'] = webhook_url

    try:
        resp = requests.post(
            build_ligen_url('requests'),
            json=data,
            timeout=10,
            headers={'Content-Type': 'application/json'}
        )
        if resp.status_code == 201:
            result = resp.json()
            persisted_email = ((result.get('email') or data['email']) if isinstance(result, dict) else data['email'])
            persisted_email = (persisted_email or '').strip().lower()
            # Guardar la solicitud local
            req = LicenseRequest(
                client_name=data['clientName'],
                email=persisted_email,
                company=company,
                device_limit=data['deviceLimit'],
                duration_days=data['durationDays'],
                webhook_url=webhook_url,
                notes=notes,
                ligen_request_id=result.get('id'),
                status='pending'
            )
            db.session.add(req)
            db.session.commit()
            return redirect(url_for('polling_page', request_id=req.id))
        else:
            error_msg = _parse_api_error(resp)
            flash(f'Error de Ligen: {error_msg}', 'danger')
    except Exception as e:
        flash(f'Error al comunicarse con Ligen: {str(e)}', 'danger')
    return redirect(url_for('request_form'))

@app.route('/polling/<int:request_id>')
def polling_page(request_id):
    req = LicenseRequest.query.get_or_404(request_id)
    return render_template('polling.html', request=req)

@app.route('/api/check_status/<int:request_id>')
def check_status(request_id):
    """Endpoint AJAX para consultar el estado de la solicitud a Ligen"""
    req = LicenseRequest.query.get_or_404(request_id)
    try:
        status_data, status_code, error_msg, request_url = _fetch_ligen_request_status(req)
        if status_code != 200:
            return jsonify({
                'error': error_msg,
                'ligenUrl': request_url,
                'ligenRequestId': req.ligen_request_id,
                'emailSent': (req.email or '').strip().lower()
            }), status_code
        return jsonify(status_data)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/requests/<int:request_id>/refresh', methods=['POST'])
def refresh_sent_request(request_id):
    req = LicenseRequest.query.get_or_404(request_id)
    try:
        _, status_code, error_msg, request_url = _fetch_ligen_request_status(req)
        if status_code == 200:
            flash(f'Solicitud #{req.id} actualizada. Estado: {req.status}', 'success')
        else:
            flash(
                f'No se pudo actualizar solicitud #{req.id}: {error_msg}. URL: {request_url}',
                'danger'
            )
    except Exception as e:
        flash(f'Error al actualizar solicitud #{req.id}: {str(e)}', 'danger')
    return redirect(url_for('sent_requests'))

@app.route('/licenses')
def list_licenses():
    licenses = License.query.order_by(License.created_at.desc()).all()
    return render_template('licenses.html', licenses=licenses)

@app.route('/licenses/<int:license_id>/validate')
def validate_license(license_id):
    license_obj = License.query.get_or_404(license_id)
    token = license_obj.token
    try:
        resp = requests.get(
            build_ligen_url('v1/license/validate'),
            headers={'License-Token': token, 'X-License-Token': token},
            timeout=10
        )
        if resp.status_code == 200:
            status_data = resp.json()
            return render_template('license_status.html', license=license_obj, status=status_data)
        else:
            error = _parse_api_error(resp, 'Error al validar')
            flash(f"Error {resp.status_code}: {error}", 'danger')
    except Exception as e:
        flash(f"Error de conexión: {str(e)}", 'danger')
    return redirect(url_for('list_licenses'))

@app.route('/check_status', methods=['GET', 'POST'])
def check_status_form():
    if request.method == 'POST':
        token = request.form.get('token')
        if not token:
            flash('Debe ingresar un token', 'warning')
            return redirect(url_for('check_status_form'))
        try:
            resp = requests.get(
                build_ligen_url('v1/license/validate'),
                headers={'License-Token': token, 'X-License-Token': token},
                timeout=10
            )
            if resp.status_code == 200:
                status_data = resp.json()
                return render_template('direct_status.html', token=token, status=status_data)
            else:
                error = _parse_api_error(resp)
                flash(f"Licencia inválida: {error}", 'danger')
        except Exception as e:
            flash(f"Error: {str(e)}", 'danger')
        return redirect(url_for('check_status_form'))
    return render_template('check_status_form.html')


@app.route('/licenses/<int:license_id>/bind_device', methods=['POST'])
def bind_device(license_id):
    license_obj = License.query.get_or_404(license_id)
    device_id = (request.form.get('deviceId') or '').strip()
    label = (request.form.get('label') or '').strip() or None

    if not device_id:
        flash('Debe ingresar deviceId para vincular el dispositivo.', 'warning')
        return redirect(url_for('validate_license', license_id=license_id))

    try:
        resp = requests.post(
            build_ligen_url('v1/license/bind-device'),
            headers={'License-Token': license_obj.token, 'Content-Type': 'application/json'},
            json={'deviceId': device_id, 'label': label},
            timeout=10
        )
        if resp.status_code in (200, 201):
            result = resp.json()
            if result.get('alreadyBound'):
                flash('El dispositivo ya estaba vinculado (idempotente).', 'info')
            else:
                flash('Dispositivo vinculado correctamente.', 'success')
        else:
            error = _parse_api_error(resp, 'Error al vincular dispositivo')
            flash(f"Error {resp.status_code}: {error}", 'danger')
    except Exception as e:
        flash(f"Error de conexión: {str(e)}", 'danger')
    return redirect(url_for('validate_license', license_id=license_id))


@app.route('/webhooks/ligen/license-activated', methods=['POST'])
def webhook_license_activated():
    try:
        body = request.get_json(silent=True) or {}
        if body.get('event') != 'license.activated':
            return jsonify({'error': 'Evento no soportado'}), 400

        encrypted_payload = body.get('encryptedPayload')
        if not encrypted_payload:
            return jsonify({'error': 'encryptedPayload ausente'}), 400

        signature_header = request.headers.get('X-Ligen-Signature')
        if not _verify_webhook_signature(encrypted_payload, signature_header):
            return jsonify({'error': 'Firma inválida'}), 401

        decrypted = _decrypt_webhook_payload(encrypted_payload)

        source_request = None
        if decrypted.get('email'):
            source_request = (
                LicenseRequest.query
                .filter_by(email=decrypted['email'])
                .order_by(LicenseRequest.created_at.desc())
                .first()
            )

        _, created = _save_or_get_license(
            decrypted,
            source_request=source_request,
            ligen_license_id=decrypted.get('licenseId')
        )
        return jsonify({'ok': True, 'stored': created}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
