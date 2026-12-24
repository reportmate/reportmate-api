-- Whether any computer in use has reported Munki or Cimian.
-- The agents send isInstalled: false where neither is there.
SELECT EXISTS (
    SELECT 1
    FROM installs i
    JOIN devices d ON d.id = i.device_id
    WHERE COALESCE(d.archived, FALSE) = FALSE
      AND (
          i.data->'munki'->>'isInstalled' = 'true'
          OR i.data->'cimian'->>'isInstalled' = 'true'
      )
);
