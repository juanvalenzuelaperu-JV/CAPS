create or replace function public.caps_record_researcher_application_history()
returns trigger
language plpgsql
security definer
set search_path to ''
as $function$
begin
  if (to_jsonb(old) - 'updated_at' - 'status' - 'approved_at')
     is distinct from
     (to_jsonb(new) - 'updated_at' - 'status' - 'approved_at') then
    insert into public.caps_researcher_application_history(application_id, changed_by, snapshot)
    values (
      old.id,
      auth.uid(),
      jsonb_build_object(
        'full_name', old.full_name,
        'birth_date', old.birth_date,
        'nationality', old.nationality,
        'national_id', old.national_id,
        'email', old.email,
        'phone', old.phone,
        'education_level', old.education_level,
        'mother_tongue', old.mother_tongue,
        'other_languages', old.other_languages,
        'created_at', old.created_at,
        'updated_at', old.updated_at
      )
    );
  end if;
  return new;
end;
$function$;