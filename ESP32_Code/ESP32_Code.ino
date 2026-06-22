#include <Arduino.h>
#include <SPI.h>
#include <MFRC522.h>
#include <Adafruit_Fingerprint.h>
#include <WiFi.h>
#include <Firebase_ESP_Client.h>
#include "esp32_secrets.h"

#include <addons/TokenHelper.h>
#include <addons/RTDBHelper.h>

#define SS_PIN 5
#define RST_PIN 22
#define SENSOR_RX 27
#define SENSOR_TX 26
#define LOCK_PIN 4
#define BUZZER_PIN 2

const char* DEFAULT_USER_EMAIL = "emmansyamiel95@gmail.com";
const int MAX_RFID_ATTEMPTS = 3;
const int MAX_FINGER_ATTEMPTS = 3;
const unsigned long RFID_COOLDOWN_MS = 1200;
const unsigned long FINGER_ATTEMPT_TIMEOUT_MS = 10000;
const unsigned long FINGER_STAGE_TIMEOUT_MS = 30000;
const unsigned long FINGER_COOLDOWN_MS = 700;
const unsigned long OTP_WAIT_MS = 60000;
const unsigned long DOOR_OPEN_MS = 10000;
const unsigned long ALARM_MS = 10000;
const int LOCK_ACTIVE_LEVEL = HIGH;
const int LOCK_IDLE_LEVEL = LOW;

MFRC522 mfrc522(SS_PIN, RST_PIN);
HardwareSerial mySerial(1);
Adafruit_Fingerprint finger = Adafruit_Fingerprint(&mySerial);

FirebaseData fbdo;
FirebaseAuth auth;
FirebaseConfig config;

enum AuthStage {
  STAGE_WAIT_RFID,
  STAGE_WAIT_FINGER,
  STAGE_WAIT_OTP,
  STAGE_ALARM
};

AuthStage currentStage = STAGE_WAIT_RFID;
String activeUserEmail = "";
String activeUserUid = "";
String activeSessionId = "";
String activeLogId = "";
int rfidAttempts = 0;
int fingerAttempts = 0;
unsigned long otpStartMillis = 0;
unsigned long lastRfidReadMillis = 0;
unsigned long fingerStageStartMillis = 0;
unsigned long lastFingerAttemptMillis = 0;

void buzzerOff() {
  digitalWrite(BUZZER_PIN, HIGH);
}

void buzzerOn() {
  digitalWrite(BUZZER_PIN, LOW);
}

void beepPattern(int count, int onMs, int offMs) {
  for (int i = 0; i < count; i++) {
    buzzerOn();
    delay(onMs);
    buzzerOff();
    if (i < count - 1) {
      delay(offMs);
    }
  }
}

void beepPass() {
  beepPattern(2, 120, 100);
}

void beepFail() {
  beepPattern(3, 120, 120);
}

void beepReady() {
  beepPattern(4, 80, 80);
}

void connectWiFi() {
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("Connecting to WiFi");
  while (WiFi.status() != WL_CONNECTED) {
    Serial.print(".");
    delay(500);
  }
  Serial.println("\nWiFi Connected!");
  Serial.print("IP Address: ");
  Serial.println(WiFi.localIP());
}

void syncTime() {
  configTime(8 * 3600, 0, "pool.ntp.org", "time.nist.gov");
  Serial.print("Waiting for NTP time sync");
  time_t now = time(nullptr);
  while (now < 8 * 3600 * 2) {
    delay(500);
    Serial.print(".");
    now = time(nullptr);
  }
  Serial.println("\nTime Synchronized!");
}

void initFirebase() {
  config.api_key = FIREBASE_API_KEY;
  config.database_url = FIREBASE_DATABASE_URL;
  config.token_status_callback = tokenStatusCallback;

  // Load the Firebase device identity from the local secrets header instead of the main sketch.
  auth.user.email = FIREBASE_DEVICE_EMAIL;
  auth.user.password = FIREBASE_DEVICE_PASSWORD;

  Firebase.begin(&config, &auth);
  Firebase.reconnectWiFi(true);

  Serial.print("Initializing Firebase");
  unsigned long timeout = millis();
  while (!Firebase.ready() && (millis() - timeout < 15000)) {
    delay(500);
    Serial.print(".");
  }

  if (Firebase.ready()) {
    Serial.println("\nFirebase Ready!");
  } else {
    Serial.print("\nFirebase Failed: ");
    Serial.println(fbdo.errorReason());
  }
}

bool ensureFirebaseReady(unsigned long timeoutMs = 10000) {
  if (WiFi.status() != WL_CONNECTED) {
    WiFi.disconnect();
    WiFi.begin(WIFI_SSID, WIFI_PASS);
    unsigned long wifiStart = millis();
    while (WiFi.status() != WL_CONNECTED && (millis() - wifiStart < timeoutMs)) {
      delay(250);
    }
  }

  unsigned long firebaseStart = millis();
  while (!Firebase.ready() && (millis() - firebaseStart < timeoutMs)) {
    delay(100);
  }

  return WiFi.status() == WL_CONNECTED && Firebase.ready();
}

bool writeStringToPath(const String& path, const String& value) {
  if (Firebase.RTDB.setString(&fbdo, path.c_str(), value)) return true;
  Serial.printf("Firebase setString failed at %s: %s\n", path.c_str(), fbdo.errorReason().c_str());
  if (!ensureFirebaseReady()) return false;
  if (Firebase.RTDB.setString(&fbdo, path.c_str(), value)) return true;
  Serial.printf("Firebase setString retry failed at %s: %s\n", path.c_str(), fbdo.errorReason().c_str());
  return false;
}

bool writeIntToPath(const String& path, int value) {
  if (Firebase.RTDB.setInt(&fbdo, path.c_str(), value)) return true;
  Serial.printf("Firebase setInt failed at %s: %s\n", path.c_str(), fbdo.errorReason().c_str());
  if (!ensureFirebaseReady()) return false;
  if (Firebase.RTDB.setInt(&fbdo, path.c_str(), value)) return true;
  Serial.printf("Firebase setInt retry failed at %s: %s\n", path.c_str(), fbdo.errorReason().c_str());
  return false;
}

bool writeBoolToPath(const String& path, bool value) {
  if (Firebase.RTDB.setBool(&fbdo, path.c_str(), value)) return true;
  Serial.printf("Firebase setBool failed at %s: %s\n", path.c_str(), fbdo.errorReason().c_str());
  if (!ensureFirebaseReady()) return false;
  if (Firebase.RTDB.setBool(&fbdo, path.c_str(), value)) return true;
  Serial.printf("Firebase setBool retry failed at %s: %s\n", path.c_str(), fbdo.errorReason().c_str());
  return false;
}

bool writeDoubleToPath(const String& path, double value) {
  if (Firebase.RTDB.setDouble(&fbdo, path.c_str(), value)) return true;
  Serial.printf("Firebase setDouble failed at %s: %s\n", path.c_str(), fbdo.errorReason().c_str());
  if (!ensureFirebaseReady()) return false;
  if (Firebase.RTDB.setDouble(&fbdo, path.c_str(), value)) return true;
  Serial.printf("Firebase setDouble retry failed at %s: %s\n", path.c_str(), fbdo.errorReason().c_str());
  return false;
}

bool getStringFromPath(const String& path, String& outValue, bool logMissing = true) {
  if (Firebase.RTDB.getString(&fbdo, path.c_str())) {
    outValue = fbdo.stringData();
    return true;
  }
  String firstReason = fbdo.errorReason();
  if (!logMissing && firstReason == "path not exist") return false;
  Serial.printf("Firebase getString failed at %s: %s\n", path.c_str(), firstReason.c_str());
  if (!ensureFirebaseReady()) return false;
  if (Firebase.RTDB.getString(&fbdo, path.c_str())) {
    outValue = fbdo.stringData();
    return true;
  }
  String retryReason = fbdo.errorReason();
  if (!logMissing && retryReason == "path not exist") return false;
  Serial.printf("Firebase getString retry failed at %s: %s\n", path.c_str(), retryReason.c_str());
  return false;
}

String createUniqueId(const String& prefix) {
  return prefix + "_" + String((uint32_t)time(nullptr)) + "_" + String((uint32_t)esp_random(), HEX);
}

bool writeJsonToPath(const String& path, FirebaseJson& json) {
  if (Firebase.RTDB.setJSON(&fbdo, path.c_str(), &json)) {
    return true;
  }
  Serial.print("Firebase write failed at ");
  Serial.print(path);
  Serial.print(": ");
  Serial.println(fbdo.errorReason());
  if (!ensureFirebaseReady()) {
    return false;
  }
  if (Firebase.RTDB.setJSON(&fbdo, path.c_str(), &json)) {
    return true;
  }
  Serial.print("Firebase retry write failed at ");
  Serial.print(path);
  Serial.print(": ");
  Serial.println(fbdo.errorReason());
  return false;
}

void writeSimpleLog(
  const String& userEmail,
  const String& rfidStatus,
  const String& fingerStatus,
  const String& otpStatus,
  const String& result,
  const String& note,
  const String& failureFactor
) {
  FirebaseJson logEntry;
  logEntry.set("timestamp", (long long)time(nullptr) * 1000);
  logEntry.set("user_email", userEmail);
  logEntry.set("rfid", rfidStatus);
  logEntry.set("finger", fingerStatus);
  logEntry.set("otp", otpStatus);
  logEntry.set("result", result);
  logEntry.set("ip_address", "-");
  logEntry.set("device_id", "-");
  logEntry.set("note", note);
  logEntry.set("phase", "3_LAYER");
  logEntry.set("session_id", activeSessionId.isEmpty() ? "-" : activeSessionId);
  logEntry.set("failure_factor", failureFactor);
  Firebase.RTDB.pushJSON(&fbdo, "/Security_Logs", &logEntry);
}

void resetFlow() {
  activeUserEmail = "";
  activeUserUid = "";
  activeSessionId = "";
  activeLogId = "";
  rfidAttempts = 0;
  fingerAttempts = 0;
  otpStartMillis = 0;
  fingerStageStartMillis = 0;
  lastFingerAttemptMillis = 0;
  currentStage = STAGE_WAIT_RFID;
  writeStringToPath("/Secure_Smart_Lock/status", "LOCKED");
  writeIntToPath("/Secure_Smart_Lock/timeout", 0);
  Serial.println("Flow reset. Waiting for RFID.");
}

void triggerAlarm(const String& reason, const String& failureFactor, bool createAlarmLog = true) {
  currentStage = STAGE_ALARM;
  Serial.println(reason);
  if (createAlarmLog) {
    writeSimpleLog(
      activeUserEmail.isEmpty() ? "Unknown" : activeUserEmail,
      failureFactor == "RFID" ? "FAIL" : (failureFactor == "FINGERPRINT" || failureFactor == "OTP" ? "PASS" : "-"),
      failureFactor == "FINGERPRINT" ? "FAIL" : (failureFactor == "OTP" ? "PASS" : "-"),
      failureFactor == "OTP" ? "DENIED" : "-",
      "ALARM",
      reason,
      failureFactor
    );
  }
  writeStringToPath("/Secure_Smart_Lock/status", "ALARM");
  buzzerOn();
  delay(ALARM_MS);
  buzzerOff();
  resetFlow();
}

void openLockForApprovedOtp() {
  Serial.println("OTP approved. Opening door.");
  writeStringToPath("/Secure_Smart_Lock/status", "UNLOCKED");
  beepPass();
  digitalWrite(LOCK_PIN, LOCK_ACTIVE_LEVEL);
  delay(DOOR_OPEN_MS);
  digitalWrite(LOCK_PIN, LOCK_IDLE_LEVEL);
  writeStringToPath("/Secure_Smart_Lock/status", "LOCKED");
}

bool isAuthorizedRFID(const String& cardId) {
  return cardId == "43 43 C9 06" || cardId == "47 7B 61 06";
}

String getUserEmailFromRFID(const String& cardId) {
  if (cardId == "43 43 C9 06") return "emmansyamiel95@gmail.com";
  if (cardId == "47 7B 61 06") return "emmansyamiel95@gmail.com";
  return DEFAULT_USER_EMAIL;
}

String getUserUidFromRFID(const String& cardId) {
  if (cardId == "43 43 C9 06") return "sample_uid_001";
  if (cardId == "47 7B 61 06") return "sample_uid_001";
  return "sample_uid_001";
}

String readRFIDCard() {
  String currentID = "";
  for (byte i = 0; i < mfrc522.uid.size; i++) {
    currentID.concat(String(mfrc522.uid.uidByte[i] < 0x10 ? " 0" : " "));
    currentID.concat(String(mfrc522.uid.uidByte[i], HEX));
  }
  currentID.toUpperCase();
  return currentID.substring(1);
}

bool attemptFingerprintOnce() {
  Serial.println("Waiting for fingerprint attempt...");
  unsigned long start = millis();
  while (millis() - start < FINGER_ATTEMPT_TIMEOUT_MS) {
    int p = finger.getImage();
    if (p == FINGERPRINT_OK) {
      p = finger.image2Tz();
      if (p == FINGERPRINT_OK) {
        p = finger.fingerFastSearch();
        if (p == FINGERPRINT_OK) {
          Serial.printf("Fingerprint score: %d\n", finger.confidence);
        }
        if (p == FINGERPRINT_OK && finger.confidence >= 217) {
          Serial.println("Fingerprint matched.");
          return true;
        }

        if (p == FINGERPRINT_OK && finger.confidence < 217) {
          Serial.println("Fingerprint rejected. Score below 217.");
          return false;
        }

        if (p == FINGERPRINT_NOTFOUND) {
          Serial.println("Fingerprint not matching.");
          return false;
        }

        Serial.printf("Fingerprint search failed with code %d\n", p);
        return false;
      }
    }
    delay(25);
  }

  Serial.println("Fingerprint attempt failed or timed out.");
  return false;
}

bool createOtpSessionAndAuditLog(const String& userEmail) {
  time_t now = time(nullptr);
  activeSessionId = createUniqueId("session");
  activeLogId = createUniqueId("log");

  FirebaseJson logEntry;
  logEntry.set("timestamp", (long long)now * 1000);
  logEntry.set("user_email", userEmail);
  logEntry.set("rfid", "PASS");
  logEntry.set("finger", "PASS");
  logEntry.set("otp", "PENDING");
  logEntry.set("result", "PENDING");
  logEntry.set("ip_address", "-");
  logEntry.set("device_id", "-");
  logEntry.set("note", "RFID and fingerprint verified. Waiting for OTP.");
  logEntry.set("phase", "3_LAYER");
  logEntry.set("session_id", activeSessionId);

  if (!writeJsonToPath("/Security_Logs/" + activeLogId, logEntry)) {
    return false;
  }

  FirebaseJson sessionEntry;
  sessionEntry.set("user_email", userEmail);
  sessionEntry.set("user_uid", activeUserUid.isEmpty() ? "sample_uid_001" : activeUserUid);
  sessionEntry.set("rfid", "PASS");
  sessionEntry.set("finger", "PASS");
  sessionEntry.set("otp", "PENDING");
  sessionEntry.set("result", "PENDING");
  sessionEntry.set("phase", "3_LAYER");
  sessionEntry.set("status", "WAITING_OTP");
  sessionEntry.set("audit_log_id", activeLogId);
  sessionEntry.set("telegram_sent", false);
  sessionEntry.set("phone_ip", "-");
  sessionEntry.set("device_id", "-");
  sessionEntry.set("created_at", 0);
  sessionEntry.set("expires_at", 0);
  sessionEntry.set("otp_hash", "-");
  sessionEntry.set("verified_at", 0);
  sessionEntry.set("otp_attempts", 0);
  sessionEntry.set("max_attempts", 3);

  if (!writeJsonToPath("/Auth_Sessions/" + activeSessionId, sessionEntry)) {
    return false;
  }

  Serial.print("OTP session created: ");
  Serial.println(activeSessionId);
  return true;
}

void handleRfidStage() {
  if (millis() - lastRfidReadMillis < RFID_COOLDOWN_MS) {
    return;
  }

  if (!(mfrc522.PICC_IsNewCardPresent() && mfrc522.PICC_ReadCardSerial())) {
    return;
  }

  lastRfidReadMillis = millis();
  String currentID = readRFIDCard();
  Serial.print("RFID Scan: ");
  Serial.println(currentID);

  if (isAuthorizedRFID(currentID)) {
    activeUserEmail = getUserEmailFromRFID(currentID);
    activeUserUid = getUserUidFromRFID(currentID);
    rfidAttempts = 0;
    fingerAttempts = 0;
    fingerStageStartMillis = millis();
    currentStage = STAGE_WAIT_FINGER;
    beepPass();
    Serial.println("RFID verified. Proceed to fingerprint.");
  } else {
    rfidAttempts++;
    beepFail();
    Serial.printf("RFID failed. Attempt %d of %d\n", rfidAttempts, MAX_RFID_ATTEMPTS);
    bool isFinalAttempt = rfidAttempts >= MAX_RFID_ATTEMPTS;
    writeSimpleLog("Unknown", "FAIL", "-", "-", isFinalAttempt ? "ALARM" : "DENIED",
      "RFID verification failed. Attempt " + String(rfidAttempts) + " of " + String(MAX_RFID_ATTEMPTS) + ".",
      "RFID");
    if (isFinalAttempt) {
      triggerAlarm("RFID failed more than 3 times. Alarm triggered.", "RFID", false);
    }
  }

  mfrc522.PICC_HaltA();
  mfrc522.PCD_StopCrypto1();
}

void handleFingerStage() {
  if (millis() - fingerStageStartMillis > FINGER_STAGE_TIMEOUT_MS) {
    fingerAttempts++;
    bool isFinalAttempt = fingerAttempts >= MAX_FINGER_ATTEMPTS;
    writeSimpleLog(activeUserEmail, "PASS", "FAIL", "-", isFinalAttempt ? "ALARM" : "DENIED",
      "Fingerprint stage timed out. Attempt " + String(fingerAttempts) + " of " + String(MAX_FINGER_ATTEMPTS) + ".",
      "FINGERPRINT");
    beepFail();
    if (isFinalAttempt) {
      triggerAlarm("Fingerprint timed out more than 3 times. Alarm triggered.", "FINGERPRINT", false);
    }
    fingerStageStartMillis = millis();
    return;
  }

  if (millis() - lastFingerAttemptMillis < FINGER_COOLDOWN_MS) {
    return;
  }

  lastFingerAttemptMillis = millis();

  if (attemptFingerprintOnce()) {
    fingerAttempts = 0;
    beepPass();
    if (createOtpSessionAndAuditLog(activeUserEmail)) {
      currentStage = STAGE_WAIT_OTP;
      otpStartMillis = millis();
      writeStringToPath("/Secure_Smart_Lock/status", "WAITING_OTP");
      writeIntToPath("/Secure_Smart_Lock/timeout", 60);
      Serial.println("Fingerprint verified. OTP session waiting.");
    } else {
      triggerAlarm("Failed to create OTP session. Alarm triggered.", "OTP");
    }
  } else {
    fingerAttempts++;
    beepFail();
    Serial.printf("Fingerprint failed. Attempt %d of %d\n", fingerAttempts, MAX_FINGER_ATTEMPTS);
    bool isFinalAttempt = fingerAttempts >= MAX_FINGER_ATTEMPTS;
    writeSimpleLog(activeUserEmail, "PASS", "FAIL", "-", isFinalAttempt ? "ALARM" : "DENIED",
      "Fingerprint verification failed. Attempt " + String(fingerAttempts) + " of " + String(MAX_FINGER_ATTEMPTS) + ".",
      "FINGERPRINT");
    if (isFinalAttempt) {
      triggerAlarm("Fingerprint failed more than 3 times. Alarm triggered.", "FINGERPRINT", false);
    }
  }
}

void consumeDoorCommand() {
  writeBoolToPath("/Door_Commands/" + activeSessionId + "/consumed", true);
}

void handleOtpStage() {
  if (activeSessionId.isEmpty()) {
    resetFlow();
    return;
  }

  unsigned long elapsed = millis() - otpStartMillis;
  int remainingSeconds = elapsed < OTP_WAIT_MS ? (int)((OTP_WAIT_MS - elapsed + 999) / 1000) : 0;
  writeIntToPath("/Secure_Smart_Lock/timeout", remainingSeconds);

  if (remainingSeconds == 0) {
    Serial.println("OTP waiting window ended locally.");
    writeStringToPath("/Auth_Sessions/" + activeSessionId + "/otp", "TIME OUT");
    writeStringToPath("/Auth_Sessions/" + activeSessionId + "/result", "DENIED");
    writeStringToPath("/Auth_Sessions/" + activeSessionId + "/status", "EXPIRED");
    writeDoubleToPath("/Auth_Sessions/" + activeSessionId + "/verified_at", (double)((long long)time(nullptr) * 1000));
    writeStringToPath("/Auth_Sessions/" + activeSessionId + "/note", "OTP timed out. Door remained locked.");
    if (!activeLogId.isEmpty()) {
      writeStringToPath("/Security_Logs/" + activeLogId + "/otp", "TIME OUT");
      writeStringToPath("/Security_Logs/" + activeLogId + "/result", "DENIED");
      writeStringToPath("/Security_Logs/" + activeLogId + "/note", "OTP timed out. Door remained locked.");
      writeStringToPath("/Security_Logs/" + activeLogId + "/failure_factor", "OTP");
    }
    beepFail();
    resetFlow();
    return;
  }

  String command;
  if (getStringFromPath("/Door_Commands/" + activeSessionId + "/command", command, false)) {
    command.toUpperCase();

    if (command == "UNLOCK") {
      openLockForApprovedOtp();
      consumeDoorCommand();
      resetFlow();
      return;
    }

    if (command == "ALARM") {
      consumeDoorCommand();
      triggerAlarm("OTP failed more than 3 times. Alarm triggered.", "OTP", false);
      return;
    }
  }

  String sessionStatus;
  if (getStringFromPath("/Auth_Sessions/" + activeSessionId + "/status", sessionStatus)) {
    sessionStatus.toUpperCase();

    if (sessionStatus == "EXPIRED" || sessionStatus == "DENIED") {
      beepFail();
      Serial.println("OTP session expired or denied.");
      resetFlow();
      return;
    }
  }

  delay(250);
}

void setup() {
  pinMode(BUZZER_PIN, OUTPUT);
  buzzerOff();

  pinMode(LOCK_PIN, OUTPUT);
  digitalWrite(LOCK_PIN, LOCK_IDLE_LEVEL);

  Serial.begin(115200);
  SPI.begin();
  mfrc522.PCD_Init();
  mySerial.begin(57600, SERIAL_8N1, SENSOR_RX, SENSOR_TX);

  connectWiFi();
  syncTime();
  initFirebase();

  writeStringToPath("/Secure_Smart_Lock/status", "LOCKED");
  writeIntToPath("/Secure_Smart_Lock/timeout", 0);

  Serial.println("--- SYSTEM READY ---");
  beepReady();
}

void loop() {
  switch (currentStage) {
    case STAGE_WAIT_RFID:
      handleRfidStage();
      break;
    case STAGE_WAIT_FINGER:
      handleFingerStage();
      break;
    case STAGE_WAIT_OTP:
      handleOtpStage();
      break;
    case STAGE_ALARM:
      delay(100);
      break;
  }
}
