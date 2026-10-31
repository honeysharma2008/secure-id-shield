/**
 * Firebase client-side configuration for SecureID Shield.
 *
 * Project: id-shield-4f158
 *
 * NOTE: This file is loaded as a plain <script> inside the Chrome Extension
 * sandboxed page (app.html).  ES-module imports (import/from) are NOT
 * supported there, so we use the Firebase JS SDK v9 compat CDN builds which
 * expose globals (firebase, firebase.auth, firebase.firestore, etc.).
 * The CDN <script> tags are declared in app.html BEFORE this file.
 *
 * Collections used (mirror the backend MockFirestoreClient defaults):
 *   users · login_events · behaviour_logs · threats · alerts
 *   audit_logs · security_settings
 */

const firebaseConfig = {
  apiKey:            "026d296fddc78396c01d7f591ee31a0560948df0" ,
  authDomain:        "id-shield-9e747.firebaseapp.com",
  projectId:         "id-shield-9e747",
  storageBucket:     "id-shield-9e747.firebasestorage.app",
  messagingSenderId: "106960990194",
  appId:             "1:106960990194:web:ReplaceWithRealAppId",
  databaseURL:       "https://console.firebase.google.com/project/id-shield-9e749/database/id-shield-9e749-default-rtdb/data/~2F?fb_utm_campaign=Cloud-SS-DR-Firebase-FY26-global-gsem-1713590&fb_utm_content=text-ad&fb_utm_medium=cpc&fb_utm_source=google&fb_utm_term=KW_firebase&fb_gclid=CjwKCAjwgJHXBhBGEiwAHohJq6l3kR9dQj3L1ZzSm-KvATiJUazETZerAL_a8bwnMmTc5-HBmnbBSBoCRNAQAvD_BwE"
};

let firebaseAuthClient;
let db;
let firebaseInitError;

try {
  if (!window.firebase) {
    throw new Error("Firebase SDK failed to load. Check the extension's sandbox content security policy and network access.");
  }
  if (/example|replacewith|your[-_ ]?firebase/i.test(firebaseConfig.apiKey) ||
      /replacewith|your[-_ ]?firebase/i.test(firebaseConfig.appId)) {
    throw new Error("Firebase is not configured. Replace the placeholder apiKey and appId in frontend/js/Firebase.js with values from Firebase Console.");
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

function signOutUser() {
  requireFirebase();
  return firebaseAuthClient.signOut();
}
