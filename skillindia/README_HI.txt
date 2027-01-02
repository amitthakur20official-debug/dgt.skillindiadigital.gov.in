TRAINEE QR PORTAL — CLOUDFLARE PAGES PACKAGE

Is package ko Cloudflare Pages + Pages Functions + D1 + R2 ke liye banaya gaya hai.
PHP/MySQL ki zaroorat nahi hai.

FEATURES
- Admin-only login (students ke liye login nahi)
- Student details form: personal, ITI, exam centre, result
- Subject-wise marks ki multiple rows
- Student photo upload to Cloudflare R2
- Unique public student page + QR code
- Roll number se result search
- Student list, edit, delete
- Mobile responsive UI; supplied screenshot se inspired header

CLOUDFLARE SETUP
1. ZIP extract karein.
2. Cloudflare Dashboard > Workers & Pages > Create > Pages > Upload assets.
   `public` folder ke andar ki files upload karein. (Git deployment recommended for Functions.)
3. Functions deploy karne ke liye is project ko GitHub repository me push karke Pages project ko Git se connect karein.
   Build command: (blank)
   Build output directory: public
4. Cloudflare Dashboard > Storage & databases > D1 > Create database.
   Database name: trainee-portal
5. D1 database ke Console me `schema.sql` ka SQL run karein.
6. Pages project > Settings > Bindings:
   - D1 database binding name: DB, select trainee-portal
   - R2 bucket binding name: PHOTOS, create/select trainee-photos
7. Pages project > Settings > Variables and Secrets me:
   - SETUP_KEY = ek lamba random secret (setup ke liye)
   - APP_ORIGIN = aapki deployed site ka origin, e.g. https://your-site.pages.dev
8. Redeploy project.
9. `https://your-site.pages.dev/setup.html` kholein. SETUP_KEY, admin username aur strong password se first admin banayein.
10. Setup successful hone ke baad `SETUP_KEY` secret ko remove/change karein aur setup page delete kar dein.
11. `https://your-site.pages.dev/login.html` se admin login karein.

IMPORTANT TECHNICAL NOTES
- Cloudflare Pages Functions ko deploy karne ke liye Git integration use karein; sirf public folder ka direct upload Functions deploy nahi karta.
- QR generation browser me QRCode.js CDN se hota hai; QR page kholte waqt internet chahiye.
- Site HTTPS par hi use karein.
- Real government logos/branding is package me include nahi hain. Header me neutral institute placeholders hain. Official logos sirf permission hone par add karein.
- Public QR link jiske paas hoga, woh trainee details dekh sakega. Personal data publish karne se pehle consent/authorization lein.
- Production use se pehle backup, access control, privacy notice aur data-retention policy set karein.

CLOUDINARY PHOTO UPLOAD SETUP
1. Cloudinary Cloud name: pszwgwis
2. Create/use an UNSIGNED upload preset named: Skillindia_photoso
3. In Cloudflare Pages > Settings > Variables and Secrets, add:
   CLOUDINARY_CLOUD_NAME = pszwgwis
   CLOUDINARY_UPLOAD_PRESET = Skillindia_photoso
4. Redeploy the Pages project after saving variables.
5. Firebase Storage service-account variables are no longer needed for photo uploads.
Note: deleting a trainee removes the database record; Cloudinary asset cleanup needs a signed server-side API setup.
