from exporter import export_user_data


def register(app):
    app.add_route("/profile", profile)
    app.add_route("/export", export)


def profile(request):
    return {"user": request.user.name}


def export(request):
    return export_user_data(request.user.id)
