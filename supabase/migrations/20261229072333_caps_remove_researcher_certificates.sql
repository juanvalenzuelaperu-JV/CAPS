begin;
create schema if not exists private;
create table if not exists private.caps_researcher_certificate_archive (
  application_id uuid primary key references public.caps_researcher_applications(id),
  certificates jsonb not null default '[]'::jsonb,
  archived_at timestamptz not null default now()
);
insert into private.caps_researcher_certificate_archive (application_id, certificates)
select id, certificates from public.caps_researcher_applications
where certificates is not null and certificates <> '[]'::jsonb
on conflict (application_id) do nothing;
alter table private.caps_researcher_certificate_archive enable row level security;
revoke all on schema private from public, anon, authenticated;
grant usage on schema private to service_role;
revoke all on table private.caps_researcher_certificate_archive from public, anon, authenticated;
grant all on table private.caps_researcher_certificate_archive to service_role;
create or replace function public.caps_record_researcher_application_history()
returns trigger language plpgsql security definer set search_path to ''
as $function$
begin
  if (to_jsonb(old) - 'updated_at' - 'status' - 'approved_at' - 'certificates')
     is distinct from
     (to_jsonb(new) - 'updated_at' - 'status' - 'approved_at' - 'certificates') then
    insert into public.caps_researcher_application_history(application_id, changed_by, snapshot)
    values (old.id, auth.uid(), jsonb_build_object(
      'full_name', old.full_name, 'birth_date', old.birth_date,
      'nationality', old.nationality, 'national_id', old.national_id,
      'email', old.email, 'phone', old.phone,
      'education_level', old.education_level, 'mother_tongue', old.mother_tongue,
      'other_languages', old.other_languages, 'created_at', old.created_at,
      'updated_at', old.updated_at
    ));
  end if;
  return new;
end;
$function$;
alter table public.caps_researcher_applications drop column certificates;
commit;
