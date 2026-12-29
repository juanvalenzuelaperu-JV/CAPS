-- The application and personal-profile forms no longer collect these fields.
-- Keep historical values intact, but allow new applications to omit them.
alter table public.caps_researcher_applications
  alter column education_level drop not null,
  alter column mother_tongue drop not null;
