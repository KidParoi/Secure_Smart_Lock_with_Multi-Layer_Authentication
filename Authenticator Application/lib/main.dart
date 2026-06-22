import 'package:flutter/material.dart';
import 'package:firebase_core/firebase_core.dart';
import 'package:firebase_database/firebase_database.dart';
import 'package:firebase_auth/firebase_auth.dart';
import 'package:cloud_functions/cloud_functions.dart';
import 'package:flutter/services.dart';
import 'package:vibration/vibration.dart';
import 'dart:async';
import 'dart:io';
import 'package:http/http.dart' as http;
import 'package:device_info_plus/device_info_plus.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'firebase_options_local.dart';

const int otpWindowMs = 60000;

void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await Firebase.initializeApp(
    options: LocalFirebaseOptions.currentPlatform,
  );
  runApp(const ZeroTrustMultiUserApp());
}

class ZeroTrustMultiUserApp extends StatelessWidget {
  const ZeroTrustMultiUserApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        brightness: Brightness.dark,
        primaryColor: Colors.blueAccent,
        useMaterial3: true,
      ),
      home: StreamBuilder<User?>(
        stream: FirebaseAuth.instance.authStateChanges(),
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Scaffold(body: Center(child: CircularProgressIndicator()));
          }
          if (snapshot.hasData) return const AuthenticatorScreen();
          return const LoginScreen();
        },
      ),
    );
  }
}

class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key});

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _emailController = TextEditingController();
  final _passController = TextEditingController();
  final FirebaseFunctions _functions = FirebaseFunctions.instanceFor(region: "asia-southeast1");
  static const int _attemptsPerLevel = 3;
  static const String _attemptsKey = "auth_login_attempts";
  static const String _lockoutLevelKey = "auth_lockout_level";
  static const String _lockoutEndKey = "auth_lockout_end";
  bool _isLoading = false;
  int _loginAttempts = 0;
  int _lockoutLevel = 0;
  int _lockoutEndTime = 0;
  Timer? _lockoutTimer;
  String _lockoutMessage = "";

  @override
  void initState() {
    super.initState();
    _loadLockState();
  }

  @override
  void dispose() {
    _lockoutTimer?.cancel();
    _emailController.dispose();
    _passController.dispose();
    super.dispose();
  }

  bool get _isLockedOut => _lockoutEndTime > DateTime.now().millisecondsSinceEpoch;

  Future<void> _loadLockState() async {
    final prefs = await SharedPreferences.getInstance();
    final now = DateTime.now().millisecondsSinceEpoch;
    int attempts = prefs.getInt(_attemptsKey) ?? 0;
    int level = prefs.getInt(_lockoutLevelKey) ?? 0;
    int endTime = prefs.getInt(_lockoutEndKey) ?? 0;

    if (endTime > 0 && now >= endTime) {
      attempts = 0;
      endTime = 0;
      await prefs.setInt(_attemptsKey, attempts);
      await prefs.setInt(_lockoutEndKey, endTime);
    }

    if (!mounted) return;
    setState(() {
      _loginAttempts = attempts;
      _lockoutLevel = level;
      _lockoutEndTime = endTime;
      _lockoutMessage = _isLockedOut ? _buildLockoutMessage() : "";
    });

    if (_isLockedOut) {
      _startLockoutTicker();
    }
  }

  Future<void> _saveLockState() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setInt(_attemptsKey, _loginAttempts);
    await prefs.setInt(_lockoutLevelKey, _lockoutLevel);
    await prefs.setInt(_lockoutEndKey, _lockoutEndTime);
  }

  Future<void> _clearLockState() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.remove(_attemptsKey);
    await prefs.remove(_lockoutLevelKey);
    await prefs.remove(_lockoutEndKey);
  }

  Duration _currentLockoutDuration() {
    if (_lockoutLevel <= 1) return const Duration(seconds: 30);
    if (_lockoutLevel == 2) return const Duration(minutes: 5);
    return const Duration(minutes: 15);
  }

  String _formatRemaining(int milliseconds) {
    final totalSeconds = (milliseconds / 1000).ceil().clamp(0, 999999);
    final minutes = totalSeconds ~/ 60;
    final seconds = totalSeconds % 60;
    return minutes > 0 ? "${minutes}m ${seconds}s" : "${seconds}s";
  }

  String _buildLockoutMessage() {
    final remaining = _lockoutEndTime - DateTime.now().millisecondsSinceEpoch;
    return "Security Lockout (Level $_lockoutLevel). Try again in ${_formatRemaining(remaining)}";
  }

  void _startLockoutTicker() {
    _lockoutTimer?.cancel();
    _lockoutTimer = Timer.periodic(const Duration(seconds: 1), (timer) async {
      final remaining = _lockoutEndTime - DateTime.now().millisecondsSinceEpoch;
      if (remaining <= 0) {
        timer.cancel();
        _loginAttempts = 0;
        _lockoutEndTime = 0;
        await _saveLockState();
        if (!mounted) return;
        setState(() {
          _lockoutMessage = "";
        });
        return;
      }

      if (!mounted) return;
      setState(() {
        _lockoutMessage = _buildLockoutMessage();
      });
    });
  }

  Future<void> _triggerLockout() async {
    _lockoutLevel++;
    _lockoutEndTime = DateTime.now().millisecondsSinceEpoch + _currentLockoutDuration().inMilliseconds;
    await _saveLockState();
    if (!mounted) return;
    setState(() {
      _lockoutMessage = _buildLockoutMessage();
    });
    _startLockoutTicker();
  }

  void _login() async {
    if (_isLockedOut) {
      setState(() {
        _lockoutMessage = _buildLockoutMessage();
      });
      return;
    }

    setState(() => _isLoading = true);
    try {
      final callable = _functions.httpsCallable("secureUserSignIn");
      final result = await callable.call({
        "email": _emailController.text.trim(),
        "password": _passController.text.trim(),
      });
      final customToken = ((result.data as Map)["customToken"] ?? "").toString();
      if (customToken.isEmpty) {
        throw "Missing custom token from secure login flow.";
      }

      // Exchange the server-approved custom token for a Firebase session.
      UserCredential cred = await FirebaseAuth.instance.signInWithCustomToken(customToken);

      final dbCheck = await FirebaseDatabase.instance.ref("Users/${cred.user!.uid}").get();
      if (!dbCheck.exists) {
        await FirebaseAuth.instance.signOut();
        throw "Your access has been revoked by the administrator.";
      }

      _loginAttempts = 0;
      _lockoutLevel = 0;
      _lockoutEndTime = 0;
      _lockoutTimer?.cancel();
      await _clearLockState();
      if (mounted) {
        setState(() {
          _lockoutMessage = "";
        });
      }
    } on FirebaseFunctionsException catch (e) {
      if (e.code == "resource-exhausted") {
        final details = e.details is Map ? Map<String, dynamic>.from(e.details as Map) : <String, dynamic>{};
        _lockoutLevel = int.tryParse("${details["level"] ?? 0}") ?? (_lockoutLevel + 1);
        _lockoutEndTime = int.tryParse("${details["lockoutEnd"] ?? 0}") ?? _lockoutEndTime;
        _loginAttempts = _attemptsPerLevel * _lockoutLevel;
        await _saveLockState();
        if (mounted) {
          setState(() {
            _lockoutMessage = _buildLockoutMessage();
          });
        }
        _startLockoutTicker();
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(e.message ?? "Login temporarily locked."), backgroundColor: Colors.redAccent),
        );
        return;
      }

      if (e.code == "permission-denied") {
        _loginAttempts++;
        await _saveLockState();
        final details = e.details is Map ? Map<String, dynamic>.from(e.details as Map) : <String, dynamic>{};
        final attemptsLeft = details["attemptsLeft"];
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              content: Text("Access Denied: ${e.message ?? "Invalid credentials."}\nAttempts left: ${attemptsLeft ?? "-"}"),
              backgroundColor: Colors.redAccent,
            ),
          );
        }
        return;
      }

      throw "Access Denied: ${e.message ?? e.code}";
    } catch (e) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text("Access Denied: $e"), backgroundColor: Colors.redAccent),
      );
    } finally {
      if (mounted) {
        setState(() => _isLoading = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: const Color(0xFF0A0E21),
      body: Padding(
        padding: const EdgeInsets.all(32.0),
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            const Icon(Icons.lock_outline, size: 80, color: Colors.blueAccent),
            const SizedBox(height: 20),
            const Text("ID VERIFICATION", style: TextStyle(fontSize: 20, letterSpacing: 4, fontWeight: FontWeight.bold)),
            const SizedBox(height: 40),
            TextField(
              controller: _emailController,
              decoration: InputDecoration(
                labelText: "Email",
                filled: true,
                fillColor: Colors.white.withOpacity(0.05),
                border: OutlineInputBorder(borderRadius: BorderRadius.circular(15)),
              ),
            ),
            const SizedBox(height: 20),
            TextField(
              controller: _passController,
              obscureText: true,
              decoration: InputDecoration(
                labelText: "Password",
                filled: true,
                fillColor: Colors.white.withOpacity(0.05),
                border: OutlineInputBorder(borderRadius: BorderRadius.circular(15)),
              ),
            ),
            const SizedBox(height: 30),
            SizedBox(
              width: double.infinity,
              height: 55,
              child: ElevatedButton(
                onPressed: _isLoading || _isLockedOut ? null : _login,
                style: ElevatedButton.styleFrom(
                  backgroundColor: Colors.blueAccent,
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(15)),
                ),
                child: _isLoading ? const CircularProgressIndicator(color: Colors.white) : const Text("SIGN IN"),
              ),
            ),
            if (_lockoutMessage.isNotEmpty) ...[
              const SizedBox(height: 16),
              Text(
                _lockoutMessage,
                textAlign: TextAlign.center,
                style: const TextStyle(color: Colors.orangeAccent, fontSize: 13),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class AuthenticatorScreen extends StatefulWidget {
  const AuthenticatorScreen({super.key});

  @override
  State<AuthenticatorScreen> createState() => _AuthenticatorScreenState();
}

class _AuthenticatorScreenState extends State<AuthenticatorScreen> {
  final DatabaseReference _lockRef = FirebaseDatabase.instance.ref("Secure_Smart_Lock");
  final DatabaseReference _sessionsRef = FirebaseDatabase.instance.ref("Auth_Sessions");
  final FirebaseFunctions _functions = FirebaseFunctions.instanceFor(region: "asia-southeast1");
  final TextEditingController _otpController = TextEditingController();

  StreamSubscription<DatabaseEvent>? _killSwitchSubscription;
  Timer? _sessionPollTimer;

  int _timeLeft = 0;
  String _status = "LOCKED";
  bool _isProcessing = false;
  bool _hasBuzzedForSession = false;
  String? _activeSessionId;
  String _debugMessage = "Waiting for OTP session...";
  int _sessionTimeOffsetMs = 0;

  @override
  void initState() {
    super.initState();
    _startKillSwitchListener();
    _checkRequiredPasswordChange();
    _startSessionWatcher();
  }

  Future<void> _checkRequiredPasswordChange() async {
    final user = FirebaseAuth.instance.currentUser;
    if (user == null) return;
    final snapshot = await FirebaseDatabase.instance.ref("Users/${user.uid}/requirePasswordChange").get();
    if (snapshot.exists && snapshot.value == true) {
      if (!mounted) return;
      _showPasswordChangeDialog(user);
    }
  }

  void _showPasswordChangeDialog(User user) {
    final newPassController = TextEditingController();
    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (context) => AlertDialog(
        title: const Text("Security Update"),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text("Administrator requires you to set a new password before proceeding."),
            const SizedBox(height: 20),
            TextField(
              controller: newPassController,
              obscureText: true,
              decoration: const InputDecoration(labelText: "New Password", border: OutlineInputBorder()),
            ),
          ],
        ),
        actions: [
          ElevatedButton(
            onPressed: () async {
              if (newPassController.text.length < 6) {
                _showFeedback("Minimum 6 characters required", Colors.orange);
                return;
              }
              try {
                await user.updatePassword(newPassController.text.trim());
                await FirebaseDatabase.instance.ref("Users/${user.uid}").update({
                  "requirePasswordChange": false,
                });
                Navigator.pop(context);
                _showFeedback("Password updated. Identity Verified.", Colors.green);
              } catch (e) {
                _showFeedback("Session expired. Please re-login.", Colors.red);
                FirebaseAuth.instance.signOut();
              }
            },
            child: const Text("UPDATE PASSWORD"),
          )
        ],
      ),
    );
  }

  void _startKillSwitchListener() {
    final user = FirebaseAuth.instance.currentUser;
    if (user != null) {
      _killSwitchSubscription = FirebaseDatabase.instance.ref("Users/${user.uid}").onValue.listen((event) {
        if (!event.snapshot.exists) {
          _killSwitchSubscription?.cancel();
          FirebaseAuth.instance.signOut();
          if (mounted) {
            ScaffoldMessenger.of(context).showSnackBar(
              const SnackBar(content: Text("Access Revoked by Administrator"), backgroundColor: Colors.red),
            );
          }
        }
      });
    }
  }

  void _startSessionWatcher() {
    _syncActiveSession();
    _sessionPollTimer = Timer.periodic(const Duration(seconds: 1), (_) => _syncActiveSession());
  }

  Future<Map<String, dynamic>?> _findActiveSession() async {
    final user = FirebaseAuth.instance.currentUser;
    if (user == null) return null;

    // Query sessions by authenticated UID so Rules can enforce per-user access without trusting the client email string.
    var snapshot = await _sessionsRef.orderByChild("user_uid").equalTo(user.uid).get();
    if (!snapshot.exists && user.email != null && user.email!.isNotEmpty) {
      snapshot = await _sessionsRef.orderByChild("user_email").equalTo(user.email!.trim().toLowerCase()).get();
    }
    if (!snapshot.exists) return null;

    Map<String, dynamic>? selected;
    final now = DateTime.now().millisecondsSinceEpoch;

    for (final child in snapshot.children) {
      final raw = child.value;
      if (raw is! Map) continue;

      final data = Map<String, dynamic>.from(raw as Map);
      data["session_id"] = child.key;

      final status = (data["status"] ?? "").toString().toUpperCase();
      final createdAt = _asInt(data["created_at"]);
      final expiresAt = _asInt(data["expires_at"]);
      final isRelevant = status == "WAITING_OTP" || status == "APPROVED" || status == "DENIED" || status == "EXPIRED";
      final isFreshEnough = expiresAt == 0 || expiresAt >= now - 120000;

      if (!isRelevant || !isFreshEnough) continue;

      if (selected == null || createdAt > _asInt(selected["created_at"])) {
        selected = data;
      }
    }

    return selected;
  }

  Future<void> _syncActiveSession() async {
    try {
      final session = await _findActiveSession();
      if (!mounted) return;

      if (session == null) {
        setState(() {
          _activeSessionId = null;
          _timeLeft = 0;
          _status = "LOCKED";
          _hasBuzzedForSession = false;
          _sessionTimeOffsetMs = 0;
          _debugMessage = "No active OTP session found for this user.";
        });
        return;
      }

      final sessionId = (session["session_id"] ?? "").toString();
      final status = (session["status"] ?? "").toString().toUpperCase();
      final result = (session["result"] ?? "").toString().toUpperCase();
      final createdAt = _asInt(session["created_at"]);
      final expiresAt = _asInt(session["expires_at"]);
      final now = DateTime.now().millisecondsSinceEpoch;

      if (_activeSessionId != sessionId) {
        _hasBuzzedForSession = false;
        final rawRemainingMs = expiresAt > now ? (expiresAt - now) : 0;
        _sessionTimeOffsetMs = rawRemainingMs > otpWindowMs ? (rawRemainingMs - otpWindowMs) : 0;
      }

      final adjustedNow = now + _sessionTimeOffsetMs;
      final secondsLeft = expiresAt > adjustedNow ? ((expiresAt - adjustedNow) / 1000).ceil() : 0;

      String nextStatus;
      if (status == "APPROVED" || result == "PASS") {
        nextStatus = "UNLOCKED";
      } else if (status == "DENIED" || result == "DENIED") {
        nextStatus = "DENIED";
      } else if (status == "EXPIRED") {
        nextStatus = "EXPIRED";
      } else {
        nextStatus = "WAITING_OTP";
      }

      if (nextStatus == "WAITING_OTP" && secondsLeft > 0 && !_hasBuzzedForSession) {
        _triggerVibration();
        _hasBuzzedForSession = true;
      }

      setState(() {
        _activeSessionId = sessionId;
        _timeLeft = nextStatus == "WAITING_OTP" ? secondsLeft : 0;
        _status = nextStatus;
        _debugMessage = "Active session: $sessionId | status: $status | result: $result | created_at: $createdAt | seconds left: $secondsLeft";
      });

    } catch (e) {
      if (!mounted) return;
      setState(() {
        _activeSessionId = null;
        _timeLeft = 0;
        _status = "LOCKED";
        _sessionTimeOffsetMs = 0;
        _debugMessage = "Session read error: $e";
      });
    }
  }

  int _asInt(dynamic value) {
    if (value is int) return value;
    return int.tryParse(value?.toString() ?? "") ?? 0;
  }

  @override
  void dispose() {
    _killSwitchSubscription?.cancel();
    _sessionPollTimer?.cancel();
    _otpController.dispose();
    super.dispose();
  }

  void _triggerVibration() async {
    if (await Vibration.hasVibrator() ?? false) {
      Vibration.vibrate(pattern: [0, 500, 200, 500]);
    }
  }

  Future<String> _getBestIP() async {
    try {
      final res = await http.get(Uri.parse('https://api.ipify.org')).timeout(const Duration(seconds: 4));
      if (res.statusCode == 200) return res.body.trim();
    } catch (_) {}

    try {
      final res = await http.get(Uri.parse('https://icanhazip.com')).timeout(const Duration(seconds: 4));
      if (res.statusCode == 200) return res.body.trim();
    } catch (_) {}

    try {
      for (var interface in await NetworkInterface.list()) {
        for (var addr in interface.addresses) {
          if (addr.type == InternetAddressType.IPv4 && !addr.isLoopback) {
            return addr.address;
          }
        }
      }
    } catch (_) {}

    return "-";
  }

  Future<String> _getDeviceId() async {
    String deviceId = "-";
    final deviceInfo = DeviceInfoPlugin();

    try {
      if (Platform.isAndroid) {
        final androidInfo = await deviceInfo.androidInfo;
        deviceId = androidInfo.id;
      } else if (Platform.isIOS) {
        final iosInfo = await deviceInfo.iosInfo;
        deviceId = iosInfo.identifierForVendor ?? "-";
      }
    } catch (e) {
      debugPrint("Failed to get device info: $e");
    }

    return deviceId;
  }

  Future<void> _verifyAndUnlock() async {
    try {
      final otp = _otpController.text.trim();
      if (otp.length != 6) {
        _showFeedback("Enter 6-digit code", Colors.orange);
        setState(() => _debugMessage = "OTP input rejected: not 6 digits.");
        return;
      }

      final session = await _findActiveSession();
      if (session == null) {
        _showFeedback("No active OTP session. Scan RFID and fingerprint first.", Colors.orange);
        setState(() => _debugMessage = "Verify pressed, but no active session was found.");
        return;
      }

      final sessionId = (session["session_id"] ?? "").toString();
      if (sessionId.isEmpty) {
        _showFeedback("Session ID missing. Try again.", Colors.redAccent);
        setState(() => _debugMessage = "Active session exists but session_id is empty.");
        return;
      }

      setState(() {
        _isProcessing = true;
        _debugMessage = "Submitting OTP for session $sessionId ...";
      });

      final deviceIp = await _getBestIP();
      final deviceId = await _getDeviceId();

      final callable = _functions.httpsCallable("verifyOtpAndApproveUnlock");
      final response = await callable.call({
        "sessionId": sessionId,
        "otp": otp,
        "phoneIp": deviceIp,
        "deviceId": deviceId,
      });

      final data = Map<String, dynamic>.from(response.data as Map);
      final success = data["success"] == true;
      final reason = (data["reason"] ?? "").toString();

      if (success) {
        _otpController.clear();
        _showFeedback("OTP verified. Door unlock approved.", Colors.green);
        setState(() => _debugMessage = "OTP verify success for session $sessionId.");
      } else if (reason == "expired") {
        _showFeedback("OTP expired. Please scan again.", Colors.redAccent);
        setState(() => _debugMessage = "OTP expired for session $sessionId.");
      } else if (reason == "invalid") {
        final attemptsLeft = data["attemptsLeft"];
        _showFeedback("Incorrect OTP. Attempts left: $attemptsLeft", Colors.redAccent);
        setState(() => _debugMessage = "OTP invalid for session $sessionId. Attempts left: $attemptsLeft");
      } else if (reason == "locked") {
        _showFeedback("Too many failed OTP attempts. Alarm triggered.", Colors.redAccent);
        setState(() => _debugMessage = "OTP locked after maximum attempts for session $sessionId.");
      } else {
        _showFeedback("Verification failed.", Colors.redAccent);
        setState(() => _debugMessage = "OTP verify returned unexpected reason: $reason");
      }

      await _syncActiveSession();
      FocusScope.of(context).unfocus();
    } on FirebaseFunctionsException catch (e) {
      _showFeedback("Verification error: ${e.message}", Colors.redAccent);
      setState(() => _debugMessage = "Function error: ${e.code} | ${e.message}");
    } catch (e) {
      _showFeedback("Error: $e", Colors.redAccent);
      setState(() => _debugMessage = "Unexpected verify error: $e");
    } finally {
      if (mounted) {
        setState(() => _isProcessing = false);
      }
    }
  }

  void _showFeedback(String message, Color color) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message), backgroundColor: color, duration: const Duration(seconds: 2)),
    );
  }

  @override
  Widget build(BuildContext context) {
    bool isUnlocked = _status == "UNLOCKED";
    return Scaffold(
      backgroundColor: const Color(0xFF0A0E21),
      appBar: AppBar(
        backgroundColor: Colors.transparent,
        elevation: 0,
        actions: [IconButton(icon: const Icon(Icons.logout), onPressed: () => FirebaseAuth.instance.signOut())],
      ),
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 24.0),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              const Icon(Icons.shield, size: 60, color: Colors.blueAccent),
              const SizedBox(height: 10),
              const Text("ZERO TRUST AUTHENTICATOR", style: TextStyle(fontSize: 14, letterSpacing: 2, color: Colors.white70)),
              const Spacer(),
              Container(
                padding: const EdgeInsets.all(40),
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  border: Border.all(color: isUnlocked ? Colors.green : (_timeLeft > 0 ? Colors.redAccent : Colors.white12), width: 3),
                ),
                child: Column(
                  children: [
                    Text(
                      "$_timeLeft",
                      style: TextStyle(
                        fontSize: 60,
                        fontWeight: FontWeight.bold,
                        color: _timeLeft > 0 ? Colors.redAccent : Colors.white24,
                      ),
                    ),
                    const Text("SEC", style: TextStyle(fontSize: 12, color: Colors.white54)),
                  ],
                ),
              ),
              const SizedBox(height: 30),
              Text(
                _status,
                style: TextStyle(fontSize: 32, fontWeight: FontWeight.bold, color: isUnlocked ? Colors.green : Colors.white),
              ),
              const SizedBox(height: 12),
              Text(
                _activeSessionId == null ? "Session: none" : "Session: $_activeSessionId",
                textAlign: TextAlign.center,
                style: const TextStyle(fontSize: 13, color: Colors.white54),
              ),
              const SizedBox(height: 8),
              Text(
                _debugMessage,
                textAlign: TextAlign.center,
                style: const TextStyle(fontSize: 12, color: Colors.white60),
              ),
              const Spacer(),
              TextField(
                controller: _otpController,
                keyboardType: TextInputType.number,
                maxLength: 6,
                textAlign: TextAlign.center,
                style: const TextStyle(fontSize: 32, letterSpacing: 10, fontWeight: FontWeight.bold),
                inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                decoration: InputDecoration(
                  hintText: "000000",
                  hintStyle: const TextStyle(color: Colors.white10),
                  filled: true,
                  fillColor: Colors.white.withOpacity(0.05),
                  border: OutlineInputBorder(borderRadius: BorderRadius.circular(20), borderSide: BorderSide.none),
                  counterText: "",
                ),
              ),
              const SizedBox(height: 24),
              SizedBox(
                width: double.infinity,
                height: 60,
                child: ElevatedButton(
                  onPressed: _isProcessing ? null : _verifyAndUnlock,
                  style: ElevatedButton.styleFrom(
                    backgroundColor: Colors.blueAccent,
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20)),
                  ),
                  child: _isProcessing
                      ? const CircularProgressIndicator(color: Colors.white)
                      : const Text("VERIFY & ACCESS", style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
                ),
              ),
              const SizedBox(height: 40),
            ],
          ),
        ),
      ),
    );
  }
}
