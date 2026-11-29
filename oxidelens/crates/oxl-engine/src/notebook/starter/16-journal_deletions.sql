-- title: Deletion evidence from the journal
-- needs: mftriage_usn
-- params: [from] [to]
-- Files the USN journal saw deleted between [from] and [to] (UTC), newest
-- first. The journal records deletions the Recycle Bin never sees.
SELECT UpdateTimestamp, ParentPath, Name, UpdateReasons
FROM mftriage_usn
WHERE UpdateReasons LIKE '%FileDelete%'
  AND UpdateTimestamp BETWEEN TIMESTAMP '[from]' AND TIMESTAMP '[to]'
ORDER BY UpdateTimestamp DESC;
