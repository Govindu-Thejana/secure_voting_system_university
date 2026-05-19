from app import create_app, db
from app.models import Voter

app = create_app()
with app.app_context():
    admin = Voter.query.filter_by(username="admin").first()
    if admin:
        db.session.delete(admin)
        db.session.commit()
        print("Old admin deleted.")
    else:
        print("No admin found.")