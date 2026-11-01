/**
 * Firebase client-side configuration for SecureID Shield.
 *
 * Replace the complete configuration below with the Web app config from
 * Firebase Console. Keep all values in one Firebase project.
 *
 * NOTE: This file is loaded as a plain <script> inside the Chrome Extension
 * sandboxed page (app.html).  ES-module imports (import/from) are NOT
 * supported there, so we use the Firebase JS SDK v9 compat CDN builds which
 * expose globals (firebase, firebase.auth, firebase.firestore, etc.).
 * The CDN <script> tags are declared in app.html BEFORE this file.
 *
 * Collections used by the backend:
 *   users · login_events · behaviour_logs · threats · alerts
 *   audit_logs · security_settings
 */

const firebaseConfig = {
  apiKey:            "AIzaSyCYrTLhRH7pFlKQ6j5khywrjt9bbFJ-hUI",
  authDomain:        "id-shield-4f158.firebaseapp.com",
  databaseURL: "https://id-shield-4f158-default-rtdb.firebaseio.com",
  projectId:         "id-shield-4f158",
  storageBucket:     "id-shield-4f158.firebasestorage.app",
  messagingSenderId: "448191773393",
  appId:             "1:448191773393:web:fffb70f770de46740663f0",
  measurementId: "G-8YY1FD1R68"

};

let firebaseAuthClient;
let db;
let firebaseInitError;

try {
  if (!window.firebase) {
    throw new Error("Firebase SDK failed to load. Check the extension's sandbox content security policy and network access.");
  }
  if (Object.values(firebaseConfig).some(value => /PASTE_|your-project-id/i.test(value))) {
    throw new Error("Firebase is not configured. Copy the complete Web app config from Firebase Console into frontend/js/Firebase.js.");
  }

  const firebaseApp = firebase.apps.length ? firebase.app() : firebase.initializeApp(firebaseConfig);
  firebaseAuthClient = firebaseApp.auth();
  db = firebaseApp.firestore();
} catch (error) {
  firebaseInitError = error;
  console.error("Firebase initialization failed:", error);
}

function requireFirebase() {
  if (firebaseInitError) throw firebaseInitError;
  if (!firebaseAuthClient || !db) throw new Error("Firebase has not been initialized.");
}

/**
 * Sign in with email + password and return the Firebase ID token.
 * The token is sent as Bearer in Authorization headers to the FastAPI backend.
 *
 * @param {string} email
 * @param {string} password
 * @returns {Promise<string>} Firebase ID token
 */
async function signInAndGetToken(email, password) {
  requireFirebase();
  const credential = await firebaseAuthClient.signInWithEmailAndPassword(email, password);
  return credential.user.getIdToken();
}

/**
 * Fetch the current user's ID token (refreshed if expired).
 * Returns null when no user is signed in.
 *
 * @returns {Promise<string|null>}
 */
async function getCurrentToken() {
  requireFirebase();
  const user = firebaseAuthClient.currentUser;
  if (!user) return null;
  return user.getIdToken(/* forceRefresh */ false);
}

/**
 * Sign out the current user.
 */
function getCurrentFirebaseUser() {
  requireFirebase();
  return firebaseAuthClient.currentUser;
}

function onFirebaseAuthStateChanged(onChange, onError) {
  requireFirebase();
  return firebaseAuthClient.onAuthStateChanged(onChange, onError);
}

async function getFirebaseUserProfile(uid) {
  requireFirebase();
  const snapshot = await db.collection("users").doc(uid).get();
  return snapshot.exists ? snapshot.data() : null;
}

async function getFirebaseCollection(name, filter = null) {
  requireFirebase();
  const allowedCollections = new Set([
    "users", "alerts", "threats", "login_events",
    "behaviour_logs", "audit_logs", "security_settings"
  ]);
  if (!allowedCollections.has(name)) {
    throw new Error(`Unsupported Firestore collection: ${name}`);
  }
  let query = db.collection(name);
  if (filter) {
    if (filter.field !== "user_id" || typeof filter.value !== "string" || !filter.value) {
      throw new Error("Invalid Firestore collection filter.");
    }
    query = query.where(filter.field, "==", filter.value);
  }
  const snapshot = await query.get();
  return snapshot.docs.map(document => ({ ...document.data(), id: document.id }));
}

function signOutUser() {
  requireFirebase();
  return firebaseAuthClient.signOut();
}
