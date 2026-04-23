import argparse

from app import app, db, LicenseRequest


def is_invalid_request(req: LicenseRequest) -> bool:
    email = (req.email or '').strip()
    return (not email) or (req.ligen_request_id is None)


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Limpia solicitudes inválidas (sin email o sin ligen_request_id).'
    )
    parser.add_argument(
        '--delete',
        action='store_true',
        help='Elimina registros inválidos. Sin esta bandera solo muestra preview.'
    )
    args = parser.parse_args()

    with app.app_context():
        all_requests = LicenseRequest.query.order_by(LicenseRequest.created_at.desc()).all()
        invalid_requests = [req for req in all_requests if is_invalid_request(req)]

        if not invalid_requests:
            print('No se encontraron solicitudes inválidas.')
            return

        print(f'Solicitudes inválidas encontradas: {len(invalid_requests)}')
        for req in invalid_requests:
            print(
                f'- local_id={req.id} '
                f'ligen_request_id={req.ligen_request_id} '
                f'email={repr(req.email)} '
                f'status={req.status}'
            )

        if not args.delete:
            print('\nModo preview. Para eliminar, ejecuta: python cleanup_invalid_requests.py --delete')
            return

        for req in invalid_requests:
            db.session.delete(req)
        db.session.commit()
        print(f'Eliminadas {len(invalid_requests)} solicitudes inválidas.')


if __name__ == '__main__':
    main()
