from flask import Flask, render_template, jsonify
import pandas as pd
import joblib
import threading
import time
import smtplib
from email.mime.text import MIMEText
import numpy as np

app = Flask(__name__)

model = joblib.load("model_ids.joblib")

FEATURES = [
    'Flow Duration', 'Total Fwd Packets', 'Total Bwd Packets',
    'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
    'Fwd Packet Length Mean', 'Bwd Packet Length Mean',
    'Flow IAT Mean', 'Fwd IAT Std', 'Bwd IAT Std'
]

latest_data = {"history": []}
previous_malicious = 0

def send_alert(count):
    from datetime import datetime
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    html_content = f"""
    <html>
    <body style="font-family: Arial, sans-serif; background-color: #f8f9fa; padding: 20px;">
        <div style="max-width: 600px; margin: auto; background: #ffffff; border-radius: 8px;
                    box-shadow: 0 2px 8px rgba(0,0,0,0.1); padding: 20px;">
            <h2 style="color: #dc3545;">🚨 Intrusion Detection Alert</h2>
            <p><b>Time:</b> {timestamp}</p>
            <p><b>Alert Summary:</b> Suspicious network activity detected by your IDS system.</p>

            <table style="width:100%; border-collapse: collapse; margin-top: 15px;">
                <thead>
                    <tr style="background-color:#343a40; color:white;">
                        <th style="padding:8px; border:1px solid #dee2e6;">Detected Type</th>
                        <th style="padding:8px; border:1px solid #dee2e6;">Count</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td style="padding:8px; border:1px solid #dee2e6;">Malicious Activities</td>
                        <td style="padding:8px; border:1px solid #dee2e6; color:#dc3545; font-weight:bold;">{count}</td>
                    </tr>
                </tbody>
            </table>

            <p style="margin-top:15px;">⚠️ <b>Recommended Actions:</b></p>
            <ul>
                <li>Investigate network logs immediately.</li>
                <li>Check connected hosts for compromise indicators.</li>
                <li>Update firewall and IDS rules if necessary.</li>
            </ul>

            <p style="font-size:14px; color:#6c757d; margin-top:20px;">
                Sent automatically by your <b>Local IDS System</b>. Stay vigilant and secure. 🔒
            </p>
        </div>
    </body>
    </html>
    """

    # Create the MIMEText message with HTML content
    msg = MIMEText(html_content, "html")
    msg["Subject"] = f"🚨 IDS Alert: {count} Malicious Detections"
    msg["From"] = "hablaw30@gmail.com"
    msg["To"] = "wendetimilehindada@gmail.com"

    try:
        with smtplib.SMTP("smtp.gmail.com", 587) as server:
            server.starttls()
            server.login("hablaw30@gmail.com", "sqdhjxynrzmihakj")  # Use your app password
            server.send_message(msg)
        print(f"[+] HTML email alert sent ({count} malicious detections at {timestamp})")
    except Exception as e:
        print("[!] Email sending failed:", e)

def background_monitor():
    global latest_data, previous_malicious
    while True:
        try:
            num_samples = np.random.randint(15, 40) 
            malicious_ratio = np.random.uniform(0.05, 0.35)  
            num_malicious = int(num_samples * malicious_ratio)
            num_normal = num_samples - num_malicious

            normal_data = np.random.normal(loc=1000, scale=200, size=(num_normal, len(FEATURES)))
            attack_data = np.random.normal(loc=4000, scale=800, size=(num_malicious, len(FEATURES)))

            combined_data = np.vstack((normal_data, attack_data))
            np.random.shuffle(combined_data)
            df = pd.DataFrame(combined_data, columns=FEATURES)

            preds = model.predict(df)
            malicious = int(sum(preds == 1))
            normal = int(sum(preds == 0))

            history = latest_data.get("history", [])
            history.append({"normal": normal, "malicious": malicious})
            latest_data = {"history": history[-30:]}  

            if malicious > previous_malicious:
                send_alert(malicious)
            previous_malicious = malicious

            print(f"[Monitor] Normal: {normal} | Malicious: {malicious}")

        except Exception as e:
            print("[!] Error during monitoring:", e)
        time.sleep(10)


@app.route("/")
def dashboard():
    return render_template("dashboard.html")

@app.route("/data")
def get_data():
    return jsonify(latest_data)


if __name__ == "__main__":
    threading.Thread(target=background_monitor, daemon=True).start()
    app.run(debug=True)
