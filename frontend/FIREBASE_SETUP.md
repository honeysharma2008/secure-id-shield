# Firebase setup

The console uses Firebase Authentication (email/password) to sign in and
Cloud Firestore to read the signed-in user's `users/{uid}` profile. The
dashboard's threat, approval, and activity lists are still local demo data.

1. In Firebase Console, open project `id-shield-4f158` (or use your own
   project) and register a Web app.
2. Copy that app's configuration into `js/Firebase.js`. Replace the placeholder
   `apiKey` and `appId`; keep the other values consistent with the same project.
   Do not put a Firebase Admin service-account key in this frontend.
3. In **Authentication → Sign-in method**, enable **Email/Password** and add
   the console user accounts.
4. In Cloud Firestore, create each user's profile at `users/{Firebase Auth UID}`
   with `role` set to `Admin`, `Security Analyst`, or `User`, and `status` set
   to `active`. Profiles with an unrecognized/missing role get read-only access.
   Assign roles only through a trusted administrator or server.
5. Apply Firestore rules that allow a signed-in user to read only their own
   profile and deny client writes. For example:

   ```text
   rules_version = '2';
   service cloud.firestore {
     match /databases/{database}/documents {
       match /users/{uid} {
         allow read: if request.auth != null && request.auth.uid == uid;
         allow write: if false;
       }
       match /{document=**} {
         allow read, write: if false;
       }
     }
   }
   ```

6. Load the `frontend` directory as an unpacked Chrome extension and open the
   console. Firebase SDK network access is allowed only for the Firebase
   endpoints listed in the extension sandbox policy in `manifest.json`.

The Firebase Web API key is a public client identifier, not an authorization
secret. Firestore rules and backend token verification must enforce access.
