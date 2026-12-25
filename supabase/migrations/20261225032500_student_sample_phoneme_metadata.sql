alter table public.caps_records
  add column if not exists source_capture_id uuid,
  add column if not exists phoneme_category text,
  add column if not exists phoneme text,
  add column if not exists folder_path text,
  add column if not exists metadata_path text,
  add column if not exists group_codes text[] not null default '{}',
  add column if not exists captured_at timestamptz,
  add column if not exists technical_metadata jsonb not null default '{}'::jsonb;

create unique index if not exists caps_records_source_capture_id_uidx
  on public.caps_records(source_capture_id)
  where source_capture_id is not null;
create index if not exists caps_records_phoneme_idx
  on public.caps_records(phoneme_category, phoneme, created_at desc);

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('caps-student-metadata','caps-student-metadata',false,1048576,array['application/json'])
on conflict (id) do update set
  public = false,
  file_size_limit = 1048576,
  allowed_mime_types = array['application/json'];
