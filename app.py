from flask import Flask, render_template, request
from checker import check_strength, check_breach, check_targeted_context, estimate_hash_survival

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        password = request.form.get("password", "")
        context_raw = request.form.get("context", "")
        context_words = [w for w in context_raw.split(",") if w.strip()]

        score, feedback = check_strength(password)
        breach_count = check_breach(password)
        context_warnings = check_targeted_context(password, context_words)
        survival = estimate_hash_survival(password)
        
        result = {
            "score": score,
            "feedback": feedback,
            "breach_count": breach_count,
            "context_warnings": context_warnings,
            "survival": survival
        }
    return render_template("index.html", result=result)

if __name__ == "__main__":
    app.run(debug=False)