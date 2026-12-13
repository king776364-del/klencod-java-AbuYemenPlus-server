# سيرفر واتساب أبو يمن بلس

## المتطلبات
Node.js 18+ وقاعدة MySQL/MariaDB (utf8mb4) ونطاق عليه HTTPS (مثلاً خلف Nginx أو Cloudflare).

## التشغيل
```
cp .env.example .env     # املأ القيم
npm install
npm start
```
تُنشأ الجداول تلقائياً عند أول تشغيل.

## المسارات
- `POST /api/auth/google` — يتحقق من idToken ويصدر جلسة (30 يوماً)
- `GET/DELETE /api/me` — بيانات الحساب / حذف الحساب وكل بياناته
- `GET/POST /api/conversations` — قائمة المحادثات / بدء محادثة بالبريد
- `GET/POST /api/conversations/:id/messages` — جلب/إرسال الرسائل (للطرفين فقط)
- `GET /privacy` — صفحة سياسة الخصوصية (استخدم رابطها في Google Play)

## الأمان
كل استعلام مقيّد بحساب المستخدم الموثّق، وتحقق Google يتم على السيرفر، وتوجد حدود لعدد الطلبات.
لا تشارك ملف `.env`.
