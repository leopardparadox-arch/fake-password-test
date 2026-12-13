from flask import Flask, request, render_template_string
import time

app = Flask(__name__)

LOG_FILE = "password_log.txt"

PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Password Strength Analysis</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f4f7f6; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
        .container { background: white; padding: 40px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); width: 450px; max-width: 90%; }
        h2 { margin-top: 0; color: #333; }
        label { display: block; margin-bottom: 5px; font-weight: bold; color: #555; }
        input[type="text"] { width: 100%; padding: 10px; margin-bottom: 20px; border: 1px solid #ddd; border-radius: 4px; font-size: 16px; box-sizing: border-box; }
        button { width: 100%; padding: 12px; background: #007bff; color: white; border: none; border-radius: 4px; font-size: 16px; cursor: pointer; transition: background 0.3s; }
        button:hover { background: #0056b3; }
        .result { margin-top: 20px; }
        .meter-container { height: 10px; background: #e0e0e0; border-radius: 5px; overflow: hidden; margin: 15px 0; }
        .meter-bar { height: 100%; width: 0%; transition: width 0.5s ease-in-out, background-color 0.5s; }
        .stats { font-size: 14px; color: #666; margin-bottom: 10px; }
        .stat-row { display: flex; justify-content: space-between; margin-bottom: 5px; }
        .val { font-weight: bold; color: #333; }
        .warning { color: #d9534f; font-size: 12px; margin-top: 10px; }
        .strong-text { color: #5cb85c; }
        .weak-text { color: #d9534f; }
        .medium-text { color: #f0ad4e; }
    </style>
</head>
<body>
    <div class="container">
        <h2>Password Entropy Calculator</h2>
        <p style="color:#666; font-size:14px;">Enter a password to see calculations and save to log.</p>
        
        <form method="POST" action="/">
            <label for="pwd">Password:</label>
            <input type="text" id="pwd" name="password" required autofocus>
            <button type="submit">Analyze & Save</button>
        </form>

        {% if result_data %}
        <div class="result">
            <div class="meter-container">
                <div style="height:100%; width: {{ result_data.percent }}%; background-color: {{ result_data.color }};"></div>
            </div>
            
            <div class="stats">
                <div class="stat-row">
                    <span>Password Analyzed:</span>
                    <span class="val">{{ result_data.password_masked }}</span>
                </div>
                <div class="stat-row">
                    <span>Total Possibilities:</span>
                    <span class="val">{{ result_data.possibilities_str }}</span>
                </div>
                <div class="stat-row">
                    <span>Bits of Entropy:</span>
                    <span class="val">{{ result_data.entropy_bits }} bits</span>
                </div>
                <div class="stat-row">
                    <span>Brute Force Time (at 10^10 guesses/sec):</span>
                    <span class="val">{{ result_data.time_str }}</span>
                </div>
                <div class="stat-row">
                    <span>Strength Rating:</span>
                    <span class="val {{ result_data.text_class }}">{{ result_data.strength_text }}</span>
                </div>
            </div>
            {% if result_data.warning %}
            <div class="warning"><strong>Warning:</strong> {{ result_data.warning }}</div>
            {% endif %}
        </div>
        {% endif %}
    </div>
</body>
</html>
"""

import math

def analyze_password(pwd):
    if not pwd:
        return None

    # Calculate Charset Size
    char_set_size = 0
    if any(c.isdigit() for c in pwd): char_set_size += 10
    if any(c.islower() for c in pwd): char_set_size += 26
    if any(c.isupper() for c in pwd): char_set_size += 26
    if any(not c.isalnum() for c in pwd): char_set_size += 32
    
    if char_set_size == 0:
        char_set_size = 26

    length = len(pwd)
    
    # Entropy = Length * log2(CharsetSize)
    entropy_bits = length * math.log2(char_set_size)
    
    # Total Possibilities
    try:
        big_poss = pow(char_set_size, length)
        # Format large numbers nicely
        if big_poss > 1e15:
            exponent = int(math.log10(big_poss))
            mantissa = big_poss / (10 ** exponent)
            possibilities_str = f"{mantissa:.2f} x 10^{exponent}"
        else:
            possibilities_str = f"{big_poss:,}"
    except OverflowError:
        exponent = int(length * math.log10(char_set_size))
        possibilities_str = f"~1 x 10^{exponent}"

    # Brute Force Time (assuming 10^10 guesses per second)
    guesses_per_second = 10**10
    total_seconds = (pow(char_set_size, length) if pow(char_set_size, length) < float('inf') else float('inf')) / guesses_per_second
    
    def format_time(seconds):
        if seconds < 60: return f"{seconds:.1f} seconds"
        if seconds < 3600: return f"{seconds / 60:.1f} minutes"
        if seconds < 86400: return f"{seconds / 3600:.1f} hours"
        if seconds < 31536000: return f"{seconds / 86400:.1f} days"
        if seconds < 31536000 * 100: return f"{seconds / 31536000:.1f} years"
        
        years = seconds / 31536000
        if years > 1e9: return "> 1 billion years"
        if years > 1e6: return "> 1 million years"
        return f"{years:.2e} years"

    time_str = format_time(total_seconds)

    # Strength Determination
    color = "#d9534f"
    strength_text = "Weak"
    text_class = "weak-text"

    if entropy_bits >= 60:
        color = "#5cb85c"
        strength_text = "Strong"
        text_class = "strong-text"
    elif entropy_bits >= 35:
        color = "#f0ad4e"
        strength_text = "Medium"
        text_class = "medium-text"

    warning = ""
    if entropy_bits < 28:
        warning = "This password is easily breakable by modern hardware."

    # Prepare data for template
    # Mask password for display (show first and last char if long enough)
    masked = pwd[:2] + "*" * (len(pwd) - 4) + pwd[-2:] if len(pwd) > 4 else pwd

    return {
        "password_masked": masked,
        "possibilities_str": possibilities_str,
        "entropy_bits": round(entropy_bits, 1),
        "time_str": time_str,
        "strength_text": strength_text,
        "color": color,
        "percent": min(100, int((entropy_bits / 80) * 100)),
        "warning": warning,
        "text_class": text_class
    }

@app.route("/", methods=["GET", "POST"])
def index():
    result_data = None
    if request.method == "POST":
        pwd = request.form.get("password", "").strip()
        if pwd:
            result_data = analyze_password(pwd)
            
            # Log to file
            if result_data:
                timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
                log_entry = f"{timestamp} | Pass: {pwd} | Entropy: {result_data['entropy_bits']} bits | Time: {result_data['time_str']}\n"
                with open(LOG_FILE, "a", encoding="utf-8") as f:
                    f.write(log_entry)
                    
    return render_template_string(PAGE, result_data=result_data)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)