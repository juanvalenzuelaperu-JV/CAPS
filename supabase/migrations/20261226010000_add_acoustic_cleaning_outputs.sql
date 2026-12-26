alter table public.caps_records
  add column if not exists processed_audio_path text,
  add column if not exists processed_spectrogram_path text,
  add column if not exists processing_metadata jsonb,
  add column if not exists quality_status text;

alter table public.caps_models
  add column if not exists processed_audio_path text,
  add column if not exists processed_spectrogram_path text,
  add column if not exists processing_metadata jsonb,
  add column if not exists quality_status text;

alter table public.caps_records
  drop constraint if exists caps_records_quality_status_check;
alter table public.caps_records
  add constraint caps_records_quality_status_check
  check (quality_status is null or quality_status in ('accepted','recoverable','repeat'));

alter table public.caps_models
  drop constraint if exists caps_models_quality_status_check;
alter table public.caps_models
  add constraint caps_models_quality_status_check
  check (quality_status is null or quality_status in ('accepted','recoverable','repeat'));

comment on column public.caps_records.processing_metadata is 'Non-destructive acoustic cleaning report and processing parameters; original files remain unchanged.';
comment on column public.caps_models.processing_metadata is 'Non-destructive acoustic cleaning report and processing parameters; original files remain unchanged.';