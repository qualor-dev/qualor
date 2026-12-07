def register(app):
    app.add_route("/profile", profile)


def profile(request):
    return {"user": request.user.name}
