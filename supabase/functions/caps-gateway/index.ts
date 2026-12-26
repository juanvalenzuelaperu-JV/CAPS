import { createClient } from "npm:@supabase/supabase-js@2";

const allowedOrigin = "https://juanvalenzuelaperu-jv.github.io";
const corsHeaders = {
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info, x-caps-ingest-key, x-caps-model-upload",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};
const json = (body: unknown, status = 200, origin?: string | null) => {
  const headers = new Headers({ ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store" });
  if (origin === allowedOrigin) headers.set("Access-Control-Allow-Origin", allowedOrigin);
  return new Response(JSON.stringify(body), { status, headers });
};
const enc = (v: Uint8Array) => btoa(String.fromCharCode(...v)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
const dec = (v: string) => {
  const n = v.replace(/-/g, "+").replace(/_/g, "/");
  const b = atob(n + "=".repeat((4 - n.length % 4) % 4));
  return Uint8Array.from(b, c => c.charCodeAt(0));
};
async function hmac(secret: string, value: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value)));
}
async function issueToken(secret: string) {
  const payload = enc(new TextEncoder().encode(JSON.stringify({ scope: "caps-owner", exp: Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60 })));
  return payload + "." + enc(await hmac(secret, payload));
}
async function validToken(secret: string, token: string) {
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  try {
    const payload = JSON.parse(new TextDecoder().decode(dec(parts[0])));
    if (payload.scope !== "caps-owner" || typeof payload.exp !== "number" || payload.exp < Math.floor(Date.now() / 1000)) return false;
    const expected = await hmac(secret, parts[0]);
    const supplied = dec(parts[1]);
    if (supplied.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < supplied.length; i++) diff |= supplied[i] ^ expected[i];
    return diff === 0;
  } catch {
    return false;
  }
}
function sameSecret(a: string, b: string) {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}
function getTokenSigningSecret() {
  const raw = Deno.env.get("SUPABASE_SECRET_KEYS");
  if (raw) return raw;
  const legacy = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (legacy) return legacy;
  throw new Error("Missing server token signing key");
}
function getAdmin() {
  const url = Deno.env.get("SUPABASE_URL");
  const raw = Deno.env.get("SUPABASE_SECRET_KEYS");
  const legacy = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  let key = legacy;
  if (raw) {
    try { key = JSON.parse(raw).default ?? key; } catch { /* use legacy key */ }
  }
  if (!url || !key) throw new Error("Missing server Supabase credentials");
  return createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });
}
function extension(mime: string, kind: "image" | "audio") {
  const map: Record<string, string> = kind === "image"
    ? { "image/png": "png", "image/jpeg": "jpg", "image/webp": "webp" }
    : { "audio/webm": "webm", "audio/ogg": "ogg", "audio/mp4": "m4a", "audio/mpeg": "mp3", "audio/wav": "wav", "audio/x-wav": "wav", "audio/aac": "aac", "audio/flac": "flac", "audio/x-flac": "flac" };
  return map[mime.toLowerCase()] ?? null;
}
async function withSignedUrls(admin: ReturnType<typeof createClient>, record: Record<string, unknown>) {
  const [image, audio, metadata, processedAudio, processedImage] = await Promise.all([
    admin.storage.from("caps-spectrograms").createSignedUrl(String(record.spectrogram_path), 1800),
    admin.storage.from("caps-audio").createSignedUrl(String(record.audio_path), 1800),
    record.metadata_path
      ? admin.storage.from("caps-student-metadata").createSignedUrl(String(record.metadata_path), 1800, { download: "informacion_muestra.json" })
      : Promise.resolve({ data: { signedUrl: null }, error: null }),
    record.processed_audio_path ? admin.storage.from("caps-audio").createSignedUrl(String(record.processed_audio_path), 1800) : Promise.resolve({ data: { signedUrl: null }, error: null }),
    record.processed_spectrogram_path ? admin.storage.from("caps-spectrograms").createSignedUrl(String(record.processed_spectrogram_path), 1800) : Promise.resolve({ data: { signedUrl: null }, error: null }),
  ]);
  if (image.error || audio.error || metadata.error || processedAudio.error || processedImage.error) throw new Error("Could not sign private files");
  return { ...record, spectrogram_url: image.data.signedUrl, audio_url: audio.data.signedUrl, metadata_url: metadata.data.signedUrl, processed_audio_url: processedAudio.data.signedUrl, processed_spectrogram_url: processedImage.data.signedUrl };
}
function safeStorageSegment(value: string) {
  const safe = value
    .replace(/[^\x00-\x7F]/g, (character) => "_u" + character.codePointAt(0)!.toString(16) + "_")
    .replace(/[^A-Za-z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 100);
  if (!safe) throw new Error("Could not create a safe storage path.");
  return safe;
}
async function saveIncomingSample(admin: ReturnType<typeof createClient>, form: FormData) {
  const participantCode = String(form.get("participant_code") ?? "").trim();
  const durationMs = Number(form.get("duration_ms") ?? 0);
  const category = String(form.get("category") ?? "").trim();
  const phoneme = String(form.get("phoneme") ?? "").trim();
  const capturedAtRaw = String(form.get("captured_at") ?? "").trim();
  const recordedAt = String(form.get("recorded_at") ?? "").trim();
  const rawTechnical = String(form.get("technical_metadata") ?? "{}");
    const rawProcessing = String(form.get("processing_metadata") ?? "{}");
  if (rawProcessing.length > 20000) throw new Error("Acoustic cleaning report is too large");
  const rawGroups = String(form.get("group_codes") ?? "[]");
  const image = form.get("spectrogram");
  const audio = form.get("audio");
  const selectedAudio = form.get("selected_audio");
  const allowed: Record<string, string[]> = {
    vocales: ["ɪ","e","æ","ʌ","ɒ","ʊ","ə","iː","ɑː","ɔː","uː","ɜː"],
    diptongos: ["eɪ","aɪ","ɔɪ","əʊ","aʊ","ɪə","eə","ʊə"],
    consonantes: ["p","b","t","d","k","ɡ","f","v","θ","ð","s","z","ʃ","ʒ","h","tʃ","dʒ","m","n","ŋ","l","ɹ","j","w"]
  };
  if (!/^[A-Za-z0-9_-]{2,80}$/.test(participantCode)) throw new Error("Invalid participant code");
  if (!Object.prototype.hasOwnProperty.call(allowed, category) || !allowed[category].includes(phoneme)) {
    throw new Error("Invalid British English IPA category or phoneme");
  }
  if (!Number.isInteger(durationMs) || durationMs < 20 || durationMs > 1200) throw new Error("Voice segments must be between 20 ms and 1200 ms");
  if (!(image instanceof File) || !(audio instanceof File) || !(selectedAudio instanceof File)) throw new Error("Source audio, selected voice segment, and spectrogram are required");
  if (image.type.toLowerCase() !== "image/png") throw new Error("The spectrogram must be a PNG image");
  if (selectedAudio.type.split(";")[0].trim().toLowerCase() !== audio.type.split(";")[0].trim().toLowerCase()) throw new Error("Duplicated audio must preserve the original format");
  let processing: Record<string, unknown>;
  try { processing = JSON.parse(rawProcessing); } catch { throw new Error("Invalid acoustic cleaning report"); }
  const directImageCapture = processing?.captureMode === "direct_canvas_snapshot"
    && processing?.imageProcessing === "none"
    && Number(processing?.captureDurationMs) === 1200
    && Number((processing?.spectrogram as Record<string, unknown> | undefined)?.captureStartMs) === 0
    && Number((processing?.spectrogram as Record<string, unknown> | undefined)?.captureEndMs) === 1200;
  const quality = processing?.quality as Record<string, unknown> | undefined;
  if (!processing || typeof processing !== "object" || Array.isArray(processing)) throw new Error("Invalid capture metadata");
  if (!directImageCapture) {
    if (!quality || !["accepted","recoverable","repeat"].includes(String(quality.status))) throw new Error("Missing acoustic cleaning quality report");
    if (quality.status === "repeat") throw new Error("The sample failed quality control and must be recorded again");
    const selectedSegment = processing.selectedSegment as Record<string, unknown> | undefined;
    const signalTreatment = processing.signalTreatment as Record<string, unknown> | undefined;
    if (!selectedSegment || Number(selectedSegment.durationMs) !== durationMs || selectedSegment.fullTimelinePreserved !== false) throw new Error("Selected voice segment duration does not match the uploaded sample");
    if (!signalTreatment || signalTreatment.temporalTrimOnly !== true || signalTreatment.dcOffsetRemoved !== false || signalTreatment.noiseReductionApplied !== false || signalTreatment.filteringApplied !== false) throw new Error("Voice samples must remain unfiltered; temporal trimming only");
  } else if (durationMs !== 1200) throw new Error("Direct spectrogram capture must last exactly 1200 ms");
  const audioMime = audio.type.split(";")[0].trim().toLowerCase();
  const audioExt = extension(audioMime, "audio");
  if (!audioExt) throw new Error("Unsupported audio format");
  if (image.size < 1 || image.size > 8 * 1024 * 1024) throw new Error("Spectrogram must be 8 MB or smaller");
  if (audio.size < 1 || audio.size > 5 * 1024 * 1024 || selectedAudio.size < 1 || selectedAudio.size > 5 * 1024 * 1024) throw new Error("Source and selected audio files must be 5 MB or smaller");
  if (rawTechnical.length > 12000 || rawGroups.length > 8000) throw new Error("Metadata exceeds the allowed length");
  let technical: Record<string, unknown>;
  let groupCodes: string[];
  try {
    technical = JSON.parse(rawTechnical);
    groupCodes = JSON.parse(rawGroups);
  } catch { throw new Error("Invalid capture metadata"); }
  if (!technical || typeof technical !== "object" || Array.isArray(technical)) throw new Error("Invalid technical metadata");
  if (!Array.isArray(groupCodes) || groupCodes.length > 20 || groupCodes.some(code => typeof code !== "string" || !/^[A-Za-z0-9_-]{8,80}$/.test(code))) {
    throw new Error("Invalid student group references");
  }
  if (recordedAt && !/^\d{4}-\d{2}-\d{2}$/.test(recordedAt)) throw new Error("Invalid recording date");
  const capturedAt = capturedAtRaw && !Number.isNaN(Date.parse(capturedAtRaw))
    ? new Date(capturedAtRaw).toISOString()
    : new Date().toISOString();
  const captureId = String(form.get("capture_id") ?? "").trim();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(captureId)) {
    throw new Error("Invalid capture identifier");
  }
  const { data: existing, error: existingError } = await admin.from("caps_records")
    .select("id").eq("source_capture_id", captureId).maybeSingle();
  if (existingError) throw existingError;
  if (existing) return { id: existing.id, duplicate: true };

  const id = crypto.randomUUID();
  const studentFolderPath = "students/" + participantCode;
  const folderPath = studentFolderPath + "/" + category + "/" + safeStorageSegment(phoneme) + "/" + id;
  const imagePath = folderPath + "/espectrograma.png";
  const audioPath = folderPath + "/audio_original." + audioExt;
  const selectedAudioPath = folderPath + "/audio_original_copy." + audioExt;
  const metadataPath = folderPath + "/informacion_muestra.json";
  const metadata = {
    sample_id: id,
    source_capture_id: captureId,
    participant_code: participantCode,
    student_folder_path: studentFolderPath,
    group_codes: groupCodes,
    category,
    phoneme,
    phonetic_system: "British English IPA · RP reference inventory",
    capture_source: "school_portal",
    folder_path: folderPath,
    captured_at: capturedAt,
    created_at: new Date().toISOString(),
    recorded_at: recordedAt || null,
    audio_mime_type: audioMime,
    spectrogram_mime_type: "image/png",
    duration_ms: durationMs,
    audio_file: "audio_original." + audioExt,
    selected_audio_file: "audio_original_copy." + audioExt,
    selected_audio_mime_type: audioMime,
    spectrogram_file: "espectrograma.png",
    technical_metadata: technical,
    processing_metadata: processing,
    quality_status: directImageCapture ? null : quality.status,
  };
  const imageBucket = admin.storage.from("caps-spectrograms");
  const audioBucket = admin.storage.from("caps-audio");
  const metadataBucket = admin.storage.from("caps-student-metadata");
  const uploaded: Array<{ bucket: typeof imageBucket; path: string }> = [];
  const cleanup = async () => {
    await Promise.all(uploaded.map(item => item.bucket.remove([item.path])));
  };
  const imageUpload = await imageBucket.upload(imagePath, await image.arrayBuffer(), { contentType: "image/png", upsert: false });
  if (imageUpload.error) throw imageUpload.error;
  uploaded.push({ bucket: imageBucket, path: imagePath });
  const audioUpload = await audioBucket.upload(audioPath, await audio.arrayBuffer(), { contentType: audioMime, upsert: false });
  if (audioUpload.error) { await cleanup(); throw audioUpload.error; }
  uploaded.push({ bucket: audioBucket, path: audioPath });
  const selectedAudioUpload = await audioBucket.upload(selectedAudioPath, await selectedAudio.arrayBuffer(), { contentType: audioMime, upsert: false });
  if (selectedAudioUpload.error) { await cleanup(); throw selectedAudioUpload.error; }
  uploaded.push({ bucket: audioBucket, path: selectedAudioPath });
  const metadataUpload = await metadataBucket.upload(metadataPath, new Blob([JSON.stringify(metadata, null, 2)], { type: "application/json" }), { contentType: "application/json", upsert: false });
  if (metadataUpload.error) { await cleanup(); throw metadataUpload.error; }
  uploaded.push({ bucket: metadataBucket, path: metadataPath });

  const title = "Student sample · " + participantCode + " · /" + phoneme + "/ · " + recordedAt;
  const { data: record, error } = await admin.from("caps_records").insert({
    id,
    source_capture_id: captureId,
    title,
    participant_code: participantCode,
    group_codes: groupCodes,
    phoneme_category: category,
    phoneme,
    folder_path: folderPath,
    metadata_path: metadataPath,
    technical_metadata: technical,
    processing_metadata: processing,
    quality_status: directImageCapture ? null : quality.status,
    processed_audio_path: selectedAudioPath,
    captured_at: capturedAt,
    capture_source: "school_portal",
    duration_ms: durationMs,
    phonetic_transcription: "/" + phoneme + "/",
    language: "en-GB",
    recorded_at: recordedAt || null,
    audio_mime_type: audioMime,
    spectrogram_mime_type: "image/png",
    spectrogram_path: imagePath,
    audio_path: audioPath,
  }).select("*").single();
  if (error) { await cleanup(); throw error; }
  return record;
}

async function withSignedModelUrls(admin: ReturnType<typeof createClient>, model: Record<string, unknown>) {
  const bucket = admin.storage.from("caps-models");
  const [audio, image, metadata, processedAudio, processedImage] = await Promise.all([
    bucket.createSignedUrl(String(model.audio_path), 1800),
    bucket.createSignedUrl(String(model.spectrogram_path), 1800),
    bucket.createSignedUrl(String(model.metadata_path), 1800, { download: "informacion_modelo.json" }),
    model.processed_audio_path ? bucket.createSignedUrl(String(model.processed_audio_path), 1800) : Promise.resolve({ data: { signedUrl: null }, error: null }),
    model.processed_spectrogram_path ? bucket.createSignedUrl(String(model.processed_spectrogram_path), 1800) : Promise.resolve({ data: { signedUrl: null }, error: null }),
  ]);
  if (audio.error || image.error || metadata.error || processedAudio.error || processedImage.error) throw new Error("Could not sign official model files");
  return { ...model, audio_url: audio.data.signedUrl, spectrogram_url: image.data.signedUrl, metadata_url: metadata.data.signedUrl, processed_audio_url: processedAudio.data.signedUrl, processed_spectrogram_url: processedImage.data.signedUrl };
}
async function saveOfficialModel(admin: ReturnType<typeof createClient>, form: FormData) {
  const category = String(form.get("category") ?? "").trim();
  const phoneme = String(form.get("phoneme") ?? "").trim();
  const folderName = String(form.get("folder_name") ?? "").trim();
  const researcher = String(form.get("researcher_name") ?? "").trim().slice(0, 120);
  const durationMs = Number(form.get("duration_ms") ?? 0);
  const capturedAtRaw = String(form.get("captured_at") ?? "").trim();
  const audio = form.get("audio");
  const selectedAudio = form.get("selected_audio");
  const image = form.get("spectrogram");
    const rawProcessing = String(form.get("processing_metadata") ?? "{}");
  if (rawProcessing.length > 20000) throw new Error("Acoustic cleaning report is too large");
  const allowed = {
    vocales: ["ɪ","e","æ","ʌ","ɒ","ʊ","ə","iː","ɑː","ɔː","uː","ɜː"],
    diptongos: ["eɪ","aɪ","ɔɪ","əʊ","aʊ","ɪə","eə","ʊə"],
    consonantes: ["p","b","t","d","k","ɡ","f","v","θ","ð","s","z","ʃ","ʒ","h","tʃ","dʒ","m","n","ŋ","l","ɹ","j","w"]
  } as Record<string, string[]>;
  if (!Object.prototype.hasOwnProperty.call(allowed, category) || !allowed[category].includes(phoneme)) {
    throw new Error("Invalid British English IPA category or phoneme");
  }
  if (!/^[\p{L}\p{N}_ -]{1,80}$/u.test(folderName)) throw new Error("Invalid model folder name");
  if (!Number.isInteger(durationMs) || durationMs < 20 || durationMs > 1200) throw new Error("Official voice segments must be between 20 ms and 1200 ms");
  if (!(audio instanceof File) || !(selectedAudio instanceof File) || !(image instanceof File)) throw new Error("Source audio, selected official voice segment, and spectrogram are required");
  if (image.type.toLowerCase() !== "image/png") throw new Error("The spectrogram must be a PNG image");
  let processing: Record<string, unknown>;
  try { processing = JSON.parse(rawProcessing); } catch { throw new Error("Invalid capture metadata"); }
  const directImageCapture = processing?.captureMode === "direct_canvas_snapshot"
    && processing?.imageProcessing === "none"
    && Number(processing?.captureDurationMs) === 1200
    && Number((processing?.spectrogram as Record<string, unknown> | undefined)?.captureStartMs) === 0
    && Number((processing?.spectrogram as Record<string, unknown> | undefined)?.captureEndMs) === 1200;
  const quality = processing?.quality as Record<string, unknown> | undefined;
  if (!processing || typeof processing !== "object" || Array.isArray(processing)) throw new Error("Invalid capture metadata");
  if (!directImageCapture) {
    if (!quality || !["accepted","recoverable","repeat"].includes(String(quality.status))) throw new Error("Missing acoustic cleaning quality report");
    if (quality.status === "repeat") throw new Error("The model capture failed quality control and must be repeated");
    const selectedSegment = processing.selectedSegment as Record<string, unknown> | undefined;
    const signalTreatment = processing.signalTreatment as Record<string, unknown> | undefined;
    if (!selectedSegment || Number(selectedSegment.durationMs) !== durationMs || selectedSegment.fullTimelinePreserved !== false) throw new Error("Selected voice segment duration does not match the uploaded sample");
    if (!signalTreatment || signalTreatment.temporalTrimOnly !== true || signalTreatment.dcOffsetRemoved !== false || signalTreatment.noiseReductionApplied !== false || signalTreatment.filteringApplied !== false) throw new Error("Voice samples must remain unfiltered; temporal trimming only");
  } else if (durationMs !== 1200) throw new Error("Direct spectrogram capture must last exactly 1200 ms");
  const audioMime = audio.type.split(";")[0].trim().toLowerCase();
  if (selectedAudio.type.split(";")[0].trim().toLowerCase() !== audioMime) throw new Error("Duplicated audio must preserve the original format");
  const audioExt = extension(audioMime, "audio");
  if (!audioExt) throw new Error("Unsupported audio format");
  if (audio.size < 1 || audio.size > 5 * 1024 * 1024 || selectedAudio.size < 1 || selectedAudio.size > 5 * 1024 * 1024) throw new Error("Source and selected audio files must be 5 MB or smaller");
  if (image.size < 1 || image.size > 8 * 1024 * 1024) throw new Error("Spectrogram must be 8 MB or smaller");
  const capturedAt = capturedAtRaw && !Number.isNaN(Date.parse(capturedAtRaw)) ? new Date(capturedAtRaw).toISOString() : new Date().toISOString();
  const { data: duplicate, error: duplicateError } = await admin.from("caps_models").select("id").eq("category", category).eq("phoneme", phoneme).maybeSingle();
  if (duplicateError) throw duplicateError;
  if (duplicate) throw new Error("A model folder already exists for this phoneme. Open the existing folder instead of replacing it.");
  const id = crypto.randomUUID();
  // Storage object keys must use ASCII-safe path segments. Keep the real IPA
  // symbol and original folder name in the database/JSON metadata.
  const folderSlug = folderName
    .replace(/[^\x00-\x7F]/g, (character) => "_u" + character.codePointAt(0)!.toString(16) + "_")
    .replace(/[^A-Za-z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 120);
  if (!folderSlug) throw new Error("Could not create a safe folder name.");
  const folderPath = category + "/" + folderSlug;
  const audioPath = folderPath + "/audio_oficial_original." + audioExt;
  const selectedAudioPath = folderPath + "/audio_oficial_original_copy." + audioExt;
  const imagePath = folderPath + "/espectrograma.png";
  const metadataPath = folderPath + "/informacion_modelo.json";
  const metadata = {
    model_id: id,
    category,
    category_label: ({ vocales: "Vocales", diptongos: "Diptongos", consonantes: "Consonantes" } as Record<string,string>)[category],
    phoneme,
    phonetic_system: "British English IPA · RP reference inventory",
    folder_name: folderName,
    folder_path: folderPath,
    researcher_name: researcher || null,
    captured_at: capturedAt,
    created_at: new Date().toISOString(),
    duration_ms: durationMs,
    audio_file: "audio_oficial_original." + audioExt,
    selected_audio_file: "audio_oficial_original_copy." + audioExt,
    selected_audio_mime_type: audioMime,
    spectrogram_file: "espectrograma.png",
    processing_metadata: processing,
    quality_status: directImageCapture ? null : quality.status,
  };
  const bucket = admin.storage.from("caps-models");
  const uploaded: string[] = [];
  const audioUpload = await bucket.upload(audioPath, await audio.arrayBuffer(), { contentType: audioMime, upsert: false });
  if (audioUpload.error) throw audioUpload.error;
  uploaded.push(audioPath);
  const imageUpload = await bucket.upload(imagePath, await image.arrayBuffer(), { contentType: "image/png", upsert: false });
  if (imageUpload.error) { await bucket.remove(uploaded); throw imageUpload.error; }
  uploaded.push(imagePath);
  const selectedAudioUpload = await bucket.upload(selectedAudioPath, await selectedAudio.arrayBuffer(), { contentType: audioMime, upsert: false });
  if (selectedAudioUpload.error) { await bucket.remove(uploaded); throw selectedAudioUpload.error; }
  uploaded.push(selectedAudioPath);
  const metadataUpload = await bucket.upload(metadataPath, new Blob([JSON.stringify(metadata, null, 2)], { type: "application/json" }), { contentType: "application/json", upsert: false });
  if (metadataUpload.error) { await bucket.remove(uploaded); throw metadataUpload.error; }
  uploaded.push(metadataPath);
  const { data: row, error } = await admin.from("caps_models").insert({
    id, category, phoneme, folder_name: folderName, folder_path: folderPath,
    audio_path: audioPath, spectrogram_path: imagePath, metadata_path: metadataPath,
    duration_ms: durationMs, audio_mime_type: audioMime, spectrogram_mime_type: "image/png",
    processed_audio_path: selectedAudioPath,
    processing_metadata: processing, quality_status: directImageCapture ? null : quality.status,
    researcher_name: researcher || null, captured_at: capturedAt
  }).select("*").single();
  if (error) { await bucket.remove(uploaded); throw error; }
  return row;
}

async function removeStoredFiles(admin: ReturnType<typeof createClient>, bucketName: string, paths: Array<string | null | undefined>) {
  const unique = [...new Set(paths.filter((path): path is string => typeof path === "string" && path.length > 0))];
  if (!unique.length) return;
  const { error } = await admin.storage.from(bucketName).remove(unique);
  if (error) throw error;
}
async function deleteStudentRecord(admin: ReturnType<typeof createClient>, id: string) {
  const { data: record, error: readError } = await admin.from("caps_records").select("*").eq("id", id).maybeSingle();
  if (readError) throw readError;
  if (!record) throw new Error("La muestra ya no existe.");
  await removeStoredFiles(admin, "caps-audio", [record.audio_path, record.processed_audio_path]);
  await removeStoredFiles(admin, "caps-spectrograms", [record.spectrogram_path, record.processed_spectrogram_path]);
  await removeStoredFiles(admin, "caps-student-metadata", [record.metadata_path]);
  const { error } = await admin.from("caps_records").delete().eq("id", id);
  if (error) throw error;
  return { ok: true, id };
}
async function deleteOfficialModel(admin: ReturnType<typeof createClient>, id: string) {
  const { data: model, error: readError } = await admin.from("caps_models").select("*").eq("id", id).maybeSingle();
  if (readError) throw readError;
  if (!model) throw new Error("El modelo oficial ya no existe.");
  await removeStoredFiles(admin, "caps-models", [model.audio_path, model.processed_audio_path, model.spectrogram_path, model.processed_spectrogram_path, model.metadata_path]);
  const { error } = await admin.from("caps_models").delete().eq("id", id);
  if (error) throw error;
  return { ok: true, id };
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("Origin");
  if (req.method === "OPTIONS") {
    if (origin && origin !== allowedOrigin) return new Response("Forbidden", { status: 403 });
    const headers = new Headers(corsHeaders);
    if (origin === allowedOrigin) headers.set("Access-Control-Allow-Origin", allowedOrigin);
    return new Response("ok", { headers });
  }
  if (req.method !== "POST") return json({ error: "Método no permitido." }, 405, origin);
  if (origin && origin !== allowedOrigin) return json({ error: "Origen no permitido." }, 403, origin);

  try {
    const contentType = req.headers.get("Content-Type") ?? "";

    // Server-to-server intake only. This credential must never be placed in browser code.
    if (contentType.includes("multipart/form-data")) {
      if (req.headers.get("x-caps-model-upload") === "1") {
        const secret = Deno.env.get("CAPS_ACCESS_KEY");
        const authorization = req.headers.get("Authorization") ?? "";
        const ownerToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
        if (!secret || !(await validToken(getTokenSigningSecret(), ownerToken))) {
          return json({ error: "CAPS researcher session is invalid or expired." }, 401, origin);
        }
        const form = await req.formData();
        const admin = getAdmin();
        const model = await saveOfficialModel(admin, form);
        return json({ ok: true, model: await withSignedModelUrls(admin, model) }, 201, origin);
      }
      const expectedKey = Deno.env.get("CAPS_INGEST_KEY");
      if (!expectedKey) return json({ error: "La recepción automática aún no está habilitada." }, 503, origin);
      const suppliedKey = req.headers.get("x-caps-ingest-key") ?? "";
      if (!suppliedKey || !sameSecret(expectedKey, suppliedKey)) return json({ error: "Fuente de recepción no autorizada." }, 401, origin);
      const form = await req.formData();
      const admin = getAdmin();
      const record = await saveIncomingSample(admin, form);
      return json({ ok: true, id: record.id }, 201, origin);
    }

    const body = contentType.includes("application/json") ? await req.json() : {};
    const action = typeof body.action === "string" ? body.action : "";

    // Student profiles arrive only through the authenticated School relay.
    // The ingest credential remains server-side and is never exposed to the browser.
    if (action === "student_profile_get" || action === "student_profile_save") {
      const expectedKey = Deno.env.get("CAPS_INGEST_KEY") ?? "";
      const suppliedKey = req.headers.get("x-caps-ingest-key") ?? "";
      if (!expectedKey || !suppliedKey || !sameSecret(expectedKey, suppliedKey)) {
        return json({ error: "Fuente de recepción no autorizada." }, 401, origin);
      }

      const participantCode = typeof body.participant_code === "string" ? body.participant_code.trim() : "";
      const capsId = typeof body.caps_id === "string" ? body.caps_id.trim() : "";
      const fullName = typeof body.full_name === "string" ? body.full_name.trim() : "";
      if (!/^S-[0-9a-f]{24}$/.test(participantCode) || !/^CAPS-[A-Za-z0-9_-]{1,80}$/.test(capsId) || fullName.length < 2 || fullName.length > 160) {
        return json({ error: "Identificación del participante no válida." }, 400, origin);
      }

      const admin = getAdmin();
      if (action === "student_profile_get") {
        const { data: profile, error } = await admin.from("student_technical_profiles")
          .select("*").eq("participant_code", participantCode).maybeSingle();
        if (error) throw error;
        return json({ ok: true, complete: Boolean(profile), profile: profile ?? null }, 200, origin);
      }

      const input = body.profile && typeof body.profile === "object" && !Array.isArray(body.profile) ? body.profile : {};
      const value = (key: string, max: number) => typeof input[key] === "string" ? input[key].trim().slice(0, max) : "";
      const numberValue = (key: string) => {
        const raw = input[key];
        if (raw === "" || raw === null || raw === undefined) return null;
        const parsed = Number(raw);
        return Number.isFinite(parsed) ? parsed : null;
      };
      const age = numberValue("age");
      const sex = value("sex", 40).toLowerCase();
      const secondLevel = value("secondLanguageLevel", 20);
      const profileRow = {
        participant_code: participantCode,
        caps_id: capsId,
        full_name: fullName,
        age,
        sex,
        mother_tongue: value("motherTongue", 160),
        country_of_residence: value("countryOfResidence", 120),
        other_languages: value("otherLanguage", 500),
        second_language_level: secondLevel || null,
        current_city: value("currentCity", 160),
        years_in_current_city: numberValue("yearsInCurrentCity"),
        previous_city: value("previousCity", 160) || null,
        years_in_previous_city: numberValue("yearsInPreviousCity"),
        father_city_of_birth: value("fatherCityOfBirth", 160),
        father_years_in_birth_city: numberValue("fatherYearsInBirthCity"),
        father_languages_exposed: value("fatherLanguagesExposed", 500),
        mother_city_of_birth: value("motherCityOfBirth", 160),
        mother_years_in_birth_city: numberValue("motherYearsInBirthCity"),
        mother_languages_exposed: value("motherLanguagesExposed", 500),
      };
      const requiredText = [
        profileRow.mother_tongue, profileRow.country_of_residence, profileRow.other_languages,
        profileRow.current_city, profileRow.father_city_of_birth, profileRow.father_languages_exposed,
        profileRow.mother_city_of_birth, profileRow.mother_languages_exposed,
      ];
      const requiredNumbers = [
        profileRow.years_in_current_city, profileRow.father_years_in_birth_city,
        profileRow.mother_years_in_birth_city,
      ];
      if (!Number.isInteger(age) || age! < 1 || age! > 120 || !["male", "female"].includes(sex) ||
          requiredText.some(item => !item) || requiredNumbers.some(item => item === null || item < 0) ||
          (profileRow.years_in_previous_city !== null && profileRow.years_in_previous_city < 0) ||
          (secondLevel && !["Basic", "Intermediate", "Advanced"].includes(secondLevel))) {
        return json({ error: "Completa todos los campos obligatorios de la ficha técnica con valores válidos." }, 400, origin);
      }

      const { data: saved, error } = await admin.from("student_technical_profiles")
        .upsert(profileRow, { onConflict: "participant_code" }).select("*").single();
      if (error) throw error;
      return json({ ok: true, complete: true, profile: saved }, 200, origin);
    }

    const secret = Deno.env.get("CAPS_ACCESS_KEY");
    if (!secret) return json({ error: "La autenticación de CAPS no está configurada." }, 503, origin);


    if (action === "login") {
      const ip = (req.headers.get("cf-connecting-ip") ?? req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown").slice(0, 100);
      const admin = getAdmin();
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret + ":" + ip));
      const ipHash = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
      const { data: allowed, error } = await admin.rpc("caps_check_login_rate_limit", { p_ip_hash: ipHash });
      if (error) {
        console.error("Rate limit check failed", error.message);
        return json({ error: "No se pudo validar el acceso. Inténtalo más tarde." }, 503, origin);
      }
      if (allowed !== true) return json({ error: "Demasiados intentos. Espera 15 minutos." }, 429, origin);
      const supplied = typeof body.password === "string" ? body.password : "";
      if (!supplied || supplied.length > 512 || !sameSecret(secret, supplied)) return json({ error: "Clave incorrecta." }, 401, origin);
      return json({ ok: true, token: await issueToken(getTokenSigningSecret()), expiresIn: 30 * 24 * 60 * 60 }, 200, origin);
    }

    const authorization = req.headers.get("Authorization") ?? "";
    const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
    if (!(await validToken(getTokenSigningSecret(), token))) return json({ error: "Sesión inválida o vencida. Ingresa nuevamente." }, 401, origin);
    if (action === "verify") return json({ ok: true, authenticated: true }, 200, origin);
    if (action === "list") {
      const admin = getAdmin();
      const { data, error } = await admin.from("caps_records").select("*").order("created_at", { ascending: false }).limit(1000);
      if (error) throw error;
      const codes = [...new Set((data ?? []).map((record: Record<string, unknown>) => String(record.participant_code ?? "")).filter(Boolean))];
      const profileMap = new Map<string, Record<string, unknown>>();
      if (codes.length) {
        const { data: profiles, error: profileError } = await admin.from("student_technical_profiles")
          .select("participant_code,full_name,caps_id").in("participant_code", codes);
        if (profileError) throw profileError;
        (profiles ?? []).forEach((profile: Record<string, unknown>) => profileMap.set(String(profile.participant_code), profile));
      }
      const records = await Promise.all((data ?? []).map((record: Record<string, unknown>) => {
        const profile = profileMap.get(String(record.participant_code ?? ""));
        return withSignedUrls(admin, { ...record, student_name: profile?.full_name || null, student_caps_id: profile?.caps_id || null });
      }));
      return json({ ok: true, records }, 200, origin);
    }
    if (action === "list_models") {
      const admin = getAdmin();
      const { data, error } = await admin.from("caps_models").select("*").order("created_at", { ascending: false }).limit(300);
      if (error) throw error;
      const models = await Promise.all((data ?? []).map((model: Record<string, unknown>) => withSignedModelUrls(admin, model)));
      return json({ ok: true, models }, 200, origin);
    }
    if (action === "delete_record" || action === "delete_model") {
      const id = typeof body.id === "string" ? body.id.trim() : "";
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
        return json({ error: "Identificador de muestra no válido." }, 400, origin);
      }
      const admin = getAdmin();
      const result = action === "delete_record"
        ? await deleteStudentRecord(admin, id)
        : await deleteOfficialModel(admin, id);
      return json(result, 200, origin);
    }
    return json({ error: "Acción no reconocida." }, 400, origin);
  } catch (error) {
    console.error("CAPS gateway error:", error instanceof Error ? error.message : "unknown");
    return json({ error: "No se pudo completar la operación. Revisa los datos e inténtalo nuevamente." }, 500, origin);
  }
});
