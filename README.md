# GOATX KeyGen (Vercel + Neon Postgres)

1. อัปไฟล์ทั้งหมดขึ้น GitHub (ตั้ง repo เป็น Private)
2. Vercel: Add New > Project > เลือก repo (ไม่ต้องแก้ Build Settings)
3. Storage > เชื่อม Neon กับโปรเจกต์ (ได้ DATABASE_URL)
4. Settings > Environment Variables:
   - ADMIN_PASSWORD (จำเป็น, 12 ตัวขึ้นไป)
   - SESSION_SECRET (ใช้ค่าเดิมถ้าเคยตั้ง)
   - DISCORD_WEBHOOK_URL (ไม่บังคับ)
5. Redeploy
