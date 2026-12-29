const crypto = require("node:crypto");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");
const { onCall, HttpsError } = require("firebase-functions/v2/https");

initializeApp();

const auth = getAuth();
const db = getFirestore();
const PIN_DEFAULTS = Object.freeze({
  recipient: "123",
  disburser: "456",
  settings: "admin"
});
const PIN_TYPES = new Set(Object.keys(PIN_DEFAULTS));

function requireAuth(request) {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "سجّل الدخول أولاً.");
  }
  return request.auth.uid;
}

async function requireManagement(request) {
  const uid = requireAuth(request);
  const snap = await db.collection("managementUsers").doc(uid).get();
  const profile = snap.data();
  if (!profile || profile.role !== "management" || profile.active !== true) {
    throw new HttpsError("permission-denied", "الحساب غير مصرح له.");
  }
  return uid;
}

function cleanText(value, maxLength) {
  return typeof value === "string" ? value.trim().slice(0, maxLength) : "";
}

function makePinHash(pin, salt = crypto.randomBytes(16).toString("hex")) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(pin, salt, 64, (error, key) => {
      if (error) reject(error);
      else resolve({ salt, hash: key.toString("hex") });
    });
  });
}

async function pinMatches(pin, record) {
  if (!record?.salt || !record?.hash) return false;
  const result = await makePinHash(pin, record.salt);
  const left = Buffer.from(result.hash, "hex");
  const right = Buffer.from(record.hash, "hex");
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

async function writeAudit(branchId, action, passwordType, actorId, details = {}) {
  await db.collection("branch_security_audit").add({
    branch_id: branchId,
    action,
    password_type: passwordType,
    actor_id: actorId,
    details,
    created_at: FieldValue.serverTimestamp()
  });
}

exports.management = onCall(async request => {
  const actorId = await requireManagement(request);
  const body = request.data || {};
  const action = cleanText(body.action, 40);

  if (action === "create_branch") {
    const branchName = cleanText(body.branch_name, 120);
    const managerName = cleanText(body.manager_name, 120);
    const managerPhone = cleanText(body.manager_phone, 40);
    const email = cleanText(body.email, 254).toLowerCase();
    const password = typeof body.password === "string" ? body.password : "";
    if (!branchName || !managerName || !managerPhone || !email || password.length < 8) {
      throw new HttpsError("invalid-argument", "أكمل بيانات الفرع وكلمة مرور من 8 أحرف على الأقل.");
    }

    let user;
    try {
      user = await auth.createUser({ email, password, displayName: managerName, disabled: false });
      await db.collection("branches").doc(user.uid).set({
        branch_name: branchName,
        manager_name: managerName,
        manager_phone: managerPhone,
        email,
        active: true,
        created_at: FieldValue.serverTimestamp(),
        created_by: actorId
      });
      await db.collection("branchPinSecrets").doc(user.uid).set({
        pin_hashes: {
          recipient: await makePinHash(PIN_DEFAULTS.recipient),
          disburser: await makePinHash(PIN_DEFAULTS.disburser),
          settings: await makePinHash(PIN_DEFAULTS.settings)
        }
      });
      return { success: true, branch_id: user.uid };
    } catch (error) {
      if (user) {
        await db.collection("branches").doc(user.uid).delete().catch(() => {});
        await db.collection("branchPinSecrets").doc(user.uid).delete().catch(() => {});
      }
      if (user) await auth.deleteUser(user.uid).catch(() => {});
      if (error instanceof HttpsError) throw error;
      throw new HttpsError("already-exists", "تعذر إنشاء حساب الفرع. تأكد من البريد الإلكتروني.");
    }
  }

  const branchId = cleanText(body.branch_id, 128);
  if (!branchId) throw new HttpsError("invalid-argument", "معرّف الفرع مطلوب.");
  const branchRef = db.collection("branches").doc(branchId);
  const branchSnap = await branchRef.get();
  if (!branchSnap.exists) throw new HttpsError("not-found", "الفرع غير موجود.");

  if (action === "update_branch") {
    const updates = {
      branch_name: cleanText(body.branch_name, 120),
      manager_name: cleanText(body.manager_name, 120),
      manager_phone: cleanText(body.manager_phone, 40),
      updated_at: FieldValue.serverTimestamp(),
      updated_by: actorId
    };
    if (!updates.branch_name || !updates.manager_name || !updates.manager_phone) {
      throw new HttpsError("invalid-argument", "أكمل بيانات الفرع.");
    }
    if (body.email !== undefined) {
      updates.email = cleanText(body.email, 254).toLowerCase();
      if (!updates.email) throw new HttpsError("invalid-argument", "البريد الإلكتروني غير صالح.");
      await auth.updateUser(branchId, { email: updates.email });
    }
    await branchRef.update(updates);
    return { success: true };
  }

  if (action === "set_branch_active") {
    const active = body.active === true;
    await auth.updateUser(branchId, { disabled: !active });
    await branchRef.update({ active, updated_at: FieldValue.serverTimestamp(), updated_by: actorId });
    return { success: true };
  }

  if (action === "reset_login_password") {
    const password = typeof body.password === "string" ? body.password : "";
    if (password.length < 8) throw new HttpsError("invalid-argument", "كلمة المرور يجب ألا تقل عن 8 أحرف.");
    await auth.updateUser(branchId, { password });
    return { success: true };
  }

  if (action === "delete_branch") {
    if (body.confirm_delete !== true) throw new HttpsError("failed-precondition", "تأكيد الحذف مطلوب.");
    await auth.deleteUser(branchId);
    await branchRef.delete();
    await db.collection("branchPinSecrets").doc(branchId).delete().catch(() => {});
    return { success: true, reports_preserved: true };
  }

  if (action === "reset_pin") {
    const type = cleanText(body.type, 30);
    if (!PIN_TYPES.has(type)) throw new HttpsError("invalid-argument", "نوع الرقم غير معروف.");
    const hash = await makePinHash(PIN_DEFAULTS[type]);
    await db.collection("branchPinSecrets").doc(branchId).set(
      { pin_hashes: { [type]: hash } }, { merge: true }
    );
    await branchRef.update({ updated_at: FieldValue.serverTimestamp() });
    await writeAudit(branchId, "management_reset", type, actorId);
    return { success: true };
  }

  throw new HttpsError("invalid-argument", "العملية غير معروفة.");
});

exports.branchSettings = onCall(async request => {
  const actorId = requireAuth(request);
  const body = request.data || {};
  const branchRef = db.collection("branches").doc(actorId);
  const snap = await branchRef.get();
  if (!snap.exists || snap.data().active !== true) {
    throw new HttpsError("permission-denied", "حساب الفرع غير نشط.");
  }

  const action = cleanText(body.action, 40);
  if (action === "update_profile") {
    const branchName = cleanText(body.branch_name, 120);
    const managerPhone = cleanText(body.manager_phone, 40);
    if (!branchName || !managerPhone) throw new HttpsError("invalid-argument", "أكمل بيانات الفرع.");
    await branchRef.update({
      branch_name: branchName,
      manager_phone: managerPhone,
      updated_at: FieldValue.serverTimestamp()
    });
    return { success: true };
  }

  if (action === "change_pin") {
    const type = cleanText(body.type, 30);
    const pin = typeof body.pin === "string" ? body.pin.trim() : "";
    if (!PIN_TYPES.has(type) || pin.length < 4 || pin.length > 32) {
      throw new HttpsError("invalid-argument", "الرقم يجب أن يكون من 4 إلى 32 خانة.");
    }
    const hash = await makePinHash(pin);
    await db.collection("branchPinSecrets").doc(actorId).set(
      { pin_hashes: { [type]: hash } }, { merge: true }
    );
    await branchRef.update({ updated_at: FieldValue.serverTimestamp() });
    await writeAudit(actorId, "changed", type, actorId);
    return { success: true };
  }

  throw new HttpsError("invalid-argument", "العملية غير معروفة.");
});

exports.verifyBranchPin = onCall(async request => {
  const branchId = requireAuth(request);
  const body = request.data || {};
  const type = cleanText(body.type, 30);
  const pin = typeof body.pin === "string" ? body.pin.trim() : "";
  if (!PIN_TYPES.has(type) || !pin) throw new HttpsError("invalid-argument", "بيانات الرقم غير مكتملة.");

  const branchSnap = await db.collection("branches").doc(branchId).get();
  if (!branchSnap.exists || branchSnap.data().active !== true) {
    throw new HttpsError("permission-denied", "حساب الفرع غير نشط.");
  }
  const pinSnap = await db.collection("branchPinSecrets").doc(branchId).get();
  const match = await pinMatches(pin, pinSnap.data()?.pin_hashes?.[type]);
  if (!match) throw new HttpsError("permission-denied", "الرقم غير صحيح.");
  return { success: true };
});
