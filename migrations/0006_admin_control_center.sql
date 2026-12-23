-- Additive website administration settings. Existing users, posts and engagement data are untouched.
INSERT INTO app_settings(key,value) VALUES
 ('site_title_fa','فناوری بلاگ'),
 ('site_title_en','Technology Blog'),
 ('site_description_fa','آموزش‌ها، بررسی‌ها و تجربه‌های کاربردی دنیای فناوری.'),
 ('site_description_en','Practical technology guides, reviews and experiences.'),
 ('site_announcement_fa',''),
 ('site_announcement_en',''),
 ('public_registration_enabled','true'),
 ('comments_require_approval','true')
ON CONFLICT(key) DO NOTHING;
