create table if not exists public.caps_models (
  id uuid primary key default gen_random_uuid(),
  category text not null check (category in ('vocales','diptongos','consonantes')),
  phoneme text not null,
  folder_name text not null check (length(trim(folder_name)) between 1 and 80),
  folder_path text not null unique,
  audio_path text not null,
  spectrogram_path text not null,
  metadata_path text not null,
  duration_ms integer not null check (duration_ms > 0),
  audio_mime_type text not null,
  spectrogram_mime_type text not null default 'image/png',
  researcher_name text,
  captured_at timestamptz not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (category, phoneme)
);
create index if not exists caps_models_created_at_idx on public.caps_models (created_at desc);
alter table public.caps_models enable row level security;
revoke all on public.caps_models from anon, authenticated;
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'caps-models',
  'caps-models',
  false,
  15728620,
  array['audio/webm','audio/ogg','audio/mp4','audio/mpeg','audio/wav','audio/x-wav','audio/aac','audio/flac','image/png','application/json']
)
on conflict (id) do nothing;
comment on table public.caps_models is 'Official CAPS British English IPA reference models. Stored separately from student research samples.';
comment on column public.caps_models.folder_path is 'Virtual folder path inside the private caps-models Storage bucket.';
