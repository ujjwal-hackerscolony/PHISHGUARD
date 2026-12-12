
from flask import Flask, render_template
from dashboard.api import api

app = Flask(
    __name__,
    template_folder="web/templates",
    static_folder="web/static",
    static_url_path="/static"
)

app.register_blueprint(api)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/health")
def health():
    return {
        "status": "online",
        "application": "PHISHGUARD",
        "version": "1.0",
        "organization": "UT CYBERLABS"
    }


if __name__ == "__main__":
    print("PHISHGUARD WEB SERVER STARTING...")
    print("Open http://127.0.0.1:5000")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
