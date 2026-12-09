PRODUCT = {'slug': 'firewall-edge-check',
 'name': 'Firewall Edge Check',
 'pitch_ar': 'لمسؤول الشبكة اللي يراجع قواعد السماح قبل التغيير: يبرز القواعد المفتوحة لكل عناوين '
             'IPv4 أو IPv6، ويرفع أولوية منافذ الإدارة والبيانات الشائعة.',
 'mission_ar': 'فريقك يقارن قاعدتي دخول في جرد محوّل لصيغة مشتركة. اختر أي قاعدة تحتاج تعديل '
               'مصدرها أولاً.',
 'interpret_ar': 'القاعدة 1 مفتوحة لكل IPv4 وتشمل منفذ إدارة شائع، بعكس المصدر المحدد في القاعدة '
                 'الثانية. هذا لا يثبت أن الخدمة قابلة للوصول من خارج الشبكة.',
 'next_ar': 'ضيّق مصدر القاعدة 1 إلى مصدر الإدارة المعتمد بعد مراجعة ترتيب القواعد.',
 'limit_ar': 'لا يقبل أوامر مزوّد أو بيانات حية؛ يحتاج JSON موحداً ولا يحسب ترتيب القواعد أو ترجمة '
             'العناوين أو أثر طبقات الشبكة الأخرى.',
 'target': 'high',
 'group': 'operations',
 'group_ar': 'تشغيل واستجابة أمنية',
 'format_ar': 'JSON: rules (direction inbound/outbound، action allow/deny، source CIDR، protocol، '
              'ports).',
 'example': 'examples/firewall.json',
 'command': 'firewall-review',
 'view_title': 'بوابات الدخول على أساس قواعد محفوظة',
 'view_metrics': [['rules', 'قواعد مقروءة'], ['reachability_evaluated', 'تأكد الوصول الفعلي']]}
