use std::collections::HashSet;

/// Sorted `(Traditional, Simplified)` Chinese character mapping for pure-Rust T2S normalization.
///
/// Kept strictly sorted by the first element (`char`) for O(log N) binary search with zero allocations.
const T2S_TABLE: &[(char, char)] = &[
    ('萬', '万'),
    ('與', '与'),
    ('專', '专'),
    ('業', '业'),
    ('叢', '丛'),
    ('東', '东'),
    ('絲', '丝'),
    ('丟', '丢'),
    ('兩', '两'),
    ('嚴', '严'),
    ('喪', '丧'),
    ('個', '个'),
    ('豐', '丰'),
    ('臨', '临'),
    ('為', '为'),
    ('麗', '丽'),
    ('舉', '举'),
    ('義', '义'),
    ('樂', '乐'),
    ('習', '习'),
    ('鄉', '乡'),
    ('書', '书'),
    ('買', '买'),
    ('亂', '乱'),
    ('乾', '干'),
    ('爭', '争'),
    ('虧', '亏'),
    ('雲', '云'),
    ('亞', '亚'),
    ('產', '产'),
    ('親', '亲'),
    ('億', '亿'),
    ('僅', '仅'),
    ('從', '从'),
    ('倉', '仓'),
    ('儀', '仪'),
    ('們', '们'),
    ('價', '价'),
    ('眾', '众'),
    ('優', '优'),
    ('會', '会'),
    ('傘', '伞'),
    ('偉', '伟'),
    ('傳', '传'),
    ('傷', '伤'),
    ('倫', '伦'),
    ('偽', '伪'),
    ('體', '体'),
    ('餘', '余'),
    ('傭', '佣'),
    ('偵', '侦'),
    ('側', '侧'),
    ('僑', '侨'),
    ('傑', '杰'),
    ('備', '备'),
    ('債', '债'),
    ('傾', '倾'),
    ('儲', '储'),
    ('兒', '儿'),
    ('兌', '兑'),
    ('黨', '党'),
    ('蘭', '兰'),
    ('關', '关'),
    ('興', '兴'),
    ('茲', '兹'),
    ('養', '养'),
    ('獸', '兽'),
    ('內', '内'),
    ('冊', '册'),
    ('寫', '写'),
    ('軍', '军'),
    ('農', '农'),
    ('沖', '冲'),
    ('決', '决'),
    ('況', '况'),
    ('凍', '冻'),
    ('淨', '净'),
    ('淒', '凄'),
    ('準', '准'),
    ('涼', '凉'),
    ('減', '减'),
    ('湊', '凑'),
    ('鳳', '凤'),
    ('凱', '凯'),
    ('擊', '击'),
    ('鑿', '凿'),
    ('劃', '划'),
    ('劉', '刘'),
    ('則', '则'),
    ('剛', '刚'),
    ('創', '创'),
    ('刪', '删'),
    ('別', '别'),
    ('劑', '剂'),
    ('剝', '剥'),
    ('劇', '剧'),
    ('劍', '剑'),
    ('辦', '办'),
    ('務', '务'),
    ('動', '动'),
    ('勵', '励'),
    ('勁', '劲'),
    ('勞', '劳'),
    ('勢', '势'),
    ('勳', '勋'),
    ('勻', '匀'),
    ('匯', '汇'),
    ('區', '区'),
    ('醫', '医'),
    ('華', '华'),
    ('協', '协'),
    ('單', '单'),
    ('賣', '卖'),
    ('衛', '卫'),
    ('卻', '却'),
    ('廠', '厂'),
    ('廳', '厅'),
    ('歷', '历'),
    ('厲', '厉'),
    ('壓', '压'),
    ('厭', '厌'),
    ('縣', '县'),
    ('參', '参'),
    ('雙', '双'),
    ('發', '发'),
    ('變', '变'),
    ('敘', '叙'),
    ('疊', '叠'),
    ('葉', '叶'),
    ('號', '号'),
    ('嘆', '叹'),
    ('聽', '听'),
    ('啟', '启'),
    ('吳', '吴'),
    ('員', '员'),
    ('響', '响'),
    ('喚', '唤'),
    ('問', '问'),
    ('啞', '哑'),
    ('圍', '围'),
    ('園', '园'),
    ('圓', '圆'),
    ('圖', '图'),
    ('團', '团'),
    ('聖', '圣'),
    ('場', '场'),
    ('塊', '块'),
    ('堅', '坚'),
    ('壞', '坏'),
    ('報', '报'),
    ('墊', '垫'),
    ('墜', '坠'),
    ('執', '执'),
    ('壘', '垒'),
    ('壟', '垄'),
    ('壯', '壮'),
    ('聲', '声'),
    ('殼', '壳'),
    ('壺', '壶'),
    ('處', '处'),
    ('複', '复'),
    ('夠', '够'),
    ('頭', '头'),
    ('夾', '夹'),
    ('奪', '夺'),
    ('獎', '奖'),
    ('奧', '奥'),
    ('奮', '奋'),
    ('婦', '妇'),
    ('媽', '妈'),
    ('婁', '娄'),
    ('娛', '娱'),
    ('嬰', '婴'),
    ('孫', '孙'),
    ('學', '学'),
    ('寧', '宁'),
    ('實', '实'),
    ('審', '审'),
    ('寬', '宽'),
    ('寵', '宠'),
    ('寶', '宝'),
    ('將', '将'),
    ('尋', '寻'),
    ('對', '对'),
    ('導', '导'),
    ('爾', '尔'),
    ('塵', '尘'),
    ('堯', '尧'),
    ('屆', '届'),
    ('屬', '属'),
    ('屢', '屡'),
    ('層', '层'),
    ('歲', '岁'),
    ('島', '岛'),
    ('嶺', '岭'),
    ('幣', '币'),
    ('帥', '帅'),
    ('師', '师'),
    ('帳', '帐'),
    ('帶', '带'),
    ('幫', '帮'),
    ('幹', '干'),
    ('幾', '几'),
    ('庫', '库'),
    ('應', '应'),
    ('廟', '庙'),
    ('廢', '废'),
    ('廣', '广'),
    ('慶', '庆'),
    ('廬', '庐'),
    ('開', '开'),
    ('異', '异'),
    ('棄', '弃'),
    ('張', '张'),
    ('強', '强'),
    ('彈', '弹'),
    ('歸', '归'),
    ('當', '当'),
    ('錄', '录'),
    ('彥', '彦'),
    ('徹', '彻'),
    ('徑', '径'),
    ('徵', '征'),
    ('憶', '忆'),
    ('憂', '忧'),
    ('懷', '怀'),
    ('態', '态'),
    ('總', '总'),
    ('懇', '恳'),
    ('惡', '恶'),
    ('惱', '恼'),
    ('懸', '悬'),
    ('慣', '惯'),
    ('憲', '宪'),
    ('懲', '惩'),
    ('懶', '懒'),
    ('戲', '戏'),
    ('戰', '战'),
    ('戶', '户'),
    ('擴', '扩'),
    ('掃', '扫'),
    ('揚', '扬'),
    ('擾', '扰'),
    ('撫', '抚'),
    ('拋', '抛'),
    ('擔', '担'),
    ('擬', '拟'),
    ('擁', '拥'),
    ('擇', '择'),
    ('擋', '挡'),
    ('擠', '挤'),
    ('揮', '挥'),
    ('損', '损'),
    ('換', '换'),
    ('據', '据'),
    ('採', '采'),
    ('揀', '拣'),
    ('攤', '摊'),
    ('擺', '摆'),
    ('攝', '摄'),
    ('數', '数'),
    ('斂', '敛'),
    ('敵', '敌'),
    ('斷', '断'),
    ('無', '无'),
    ('舊', '旧'),
    ('時', '时'),
    ('晝', '昼'),
    ('顯', '显'),
    ('晉', '晋'),
    ('曬', '晒'),
    ('曉', '晓'),
    ('暫', '暂'),
    ('曆', '历'),
    ('來', '来'),
    ('楊', '杨'),
    ('極', '极'),
    ('構', '构'),
    ('標', '标'),
    ('棧', '栈'),
    ('樹', '树'),
    ('條', '条'),
    ('榮', '荣'),
    ('樓', '楼'),
    ('樣', '样'),
    ('檔', '档'),
    ('檢', '检'),
    ('權', '权'),
    ('欄', '栏'),
    ('歡', '欢'),
    ('歐', '欧'),
    ('殘', '残'),
    ('殺', '杀'),
    ('毀', '毁'),
    ('畢', '毕'),
    ('氣', '气'),
    ('漢', '汉'),
    ('沒', '没'),
    ('溝', '沟'),
    ('溫', '温'),
    ('測', '测'),
    ('滾', '滚'),
    ('滿', '满'),
    ('漁', '渔'),
    ('滲', '渗'),
    ('漲', '涨'),
    ('漸', '渐'),
    ('漿', '浆'),
    ('潔', '洁'),
    ('潛', '潜'),
    ('潤', '润'),
    ('潰', '溃'),
    ('濫', '滥'),
    ('濟', '济'),
    ('濤', '涛'),
    ('濱', '滨'),
    ('灣', '湾'),
    ('災', '灾'),
    ('點', '点'),
    ('熱', '热'),
    ('煉', '炼'),
    ('營', '营'),
    ('燈', '灯'),
    ('燒', '烧'),
    ('爛', '烂'),
    ('愛', '爱'),
    ('爺', '爷'),
    ('牆', '墙'),
    ('牘', '牍'),
    ('牽', '牵'),
    ('犧', '牺'),
    ('狀', '状'),
    ('猶', '犹'),
    ('獄', '狱'),
    ('獨', '独'),
    ('獲', '获'),
    ('獵', '猎'),
    ('獻', '献'),
    ('現', '现'),
    ('環', '环'),
    ('璽', '玺'),
    ('畫', '画'),
    ('疇', '畴'),
    ('療', '疗'),
    ('皺', '皱'),
    ('監', '监'),
    ('盤', '盘'),
    ('盡', '尽'),
    ('盧', '卢'),
    ('睜', '睁'),
    ('確', '确'),
    ('碼', '码'),
    ('礎', '础'),
    ('礙', '碍'),
    ('礦', '矿'),
    ('禮', '礼'),
    ('禱', '祷'),
    ('禍', '祸'),
    ('禦', '御'),
    ('離', '离'),
    ('種', '种'),
    ('稱', '称'),
    ('稅', '税'),
    ('穩', '稳'),
    ('窮', '穷'),
    ('竊', '窃'),
    ('競', '竞'),
    ('筆', '笔'),
    ('筍', '笋'),
    ('築', '筑'),
    ('篩', '筛'),
    ('籌', '筹'),
    ('簽', '签'),
    ('簡', '简'),
    ('範', '范'),
    ('節', '节'),
    ('類', '类'),
    ('糧', '粮'),
    ('約', '约'),
    ('紅', '红'),
    ('紀', '纪'),
    ('納', '纳'),
    ('紙', '纸'),
    ('紛', '纷'),
    ('純', '纯'),
    ('級', '级'),
    ('細', '细'),
    ('終', '终'),
    ('組', '组'),
    ('結', '结'),
    ('絕', '绝'),
    ('絞', '绞'),
    ('絡', '络'),
    ('給', '给'),
    ('統', '统'),
    ('經', '经'),
    ('綜', '综'),
    ('綠', '绿'),
    ('維', '维'),
    ('綱', '纲'),
    ('網', '网'),
    ('綿', '绵'),
    ('緊', '紧'),
    ('緒', '绪'),
    ('線', '线'),
    ('練', '练'),
    ('編', '编'),
    ('緩', '缓'),
    ('締', '缔'),
    ('緣', '缘'),
    ('縛', '缚'),
    ('縫', '缝'),
    ('縮', '缩'),
    ('縱', '纵'),
    ('績', '绩'),
    ('織', '织'),
    ('繞', '绕'),
    ('繪', '绘'),
    ('繳', '缴'),
    ('繼', '继'),
    ('續', '续'),
    ('罰', '罚'),
    ('罷', '罢'),
    ('羅', '罗'),
    ('聯', '联'),
    ('聰', '聪'),
    ('職', '职'),
    ('肅', '肃'),
    ('勝', '胜'),
    ('脈', '脉'),
    ('脫', '脱'),
    ('腦', '脑'),
    ('腫', '肿'),
    ('腳', '脚'),
    ('騰', '腾'),
    ('臟', '脏'),
    ('臺', '台'),
    ('艙', '舱'),
    ('艦', '舰'),
    ('艱', '艰'),
    ('蓋', '盖'),
    ('藍', '蓝'),
    ('藥', '药'),
    ('蘇', '苏'),
    ('虛', '虚'),
    ('補', '补'),
    ('裝', '装'),
    ('製', '制'),
    ('襲', '袭'),
    ('見', '见'),
    ('規', '规'),
    ('視', '视'),
    ('覺', '觉'),
    ('覽', '览'),
    ('觀', '观'),
    ('觸', '触'),
    ('計', '计'),
    ('訂', '订'),
    ('認', '认'),
    ('討', '讨'),
    ('讓', '让'),
    ('訓', '训'),
    ('議', '议'),
    ('訊', '讯'),
    ('記', '记'),
    ('講', '讲'),
    ('許', '许'),
    ('論', '论'),
    ('設', '设'),
    ('訪', '访'),
    ('證', '证'),
    ('評', '评'),
    ('識', '识'),
    ('詐', '诈'),
    ('訴', '诉'),
    ('診', '诊'),
    ('詞', '词'),
    ('譯', '译'),
    ('試', '试'),
    ('詩', '诗'),
    ('話', '话'),
    ('該', '该'),
    ('詳', '详'),
    ('語', '语'),
    ('誤', '误'),
    ('說', '说'),
    ('誰', '谁'),
    ('課', '课'),
    ('調', '调'),
    ('談', '谈'),
    ('請', '请'),
    ('諸', '诸'),
    ('諾', '诺'),
    ('謀', '谋'),
    ('謂', '谓'),
    ('謝', '谢'),
    ('謹', '谨'),
    ('譜', '谱'),
    ('護', '护'),
    ('讀', '读'),
    ('負', '负'),
    ('財', '财'),
    ('貢', '贡'),
    ('貧', '贫'),
    ('貨', '货'),
    ('販', '贩'),
    ('貪', '贪'),
    ('貫', '贯'),
    ('責', '责'),
    ('貴', '贵'),
    ('貸', '贷'),
    ('費', '费'),
    ('貼', '贴'),
    ('貿', '贸'),
    ('賀', '贺'),
    ('資', '资'),
    ('賠', '赔'),
    ('賦', '赋'),
    ('質', '质'),
    ('賬', '账'),
    ('賭', '赌'),
    ('賴', '赖'),
    ('賺', '赚'),
    ('購', '购'),
    ('賽', '赛'),
    ('贊', '赞'),
    ('贈', '赠'),
    ('贏', '赢'),
    ('趙', '赵'),
    ('趕', '赶'),
    ('趨', '趋'),
    ('躍', '跃'),
    ('車', '车'),
    ('軋', '轧'),
    ('軌', '轨'),
    ('軒', '轩'),
    ('軟', '软'),
    ('軸', '轴'),
    ('較', '较'),
    ('載', '载'),
    ('輔', '辅'),
    ('輕', '轻'),
    ('輛', '辆'),
    ('輝', '辉'),
    ('輩', '辈'),
    ('輪', '轮'),
    ('輯', '辑'),
    ('輸', '输'),
    ('轉', '转'),
    ('轟', '轰'),
    ('辭', '辞'),
    ('辯', '辩'),
    ('邊', '边'),
    ('達', '达'),
    ('違', '违'),
    ('遙', '遥'),
    ('遜', '逊'),
    ('遠', '远'),
    ('適', '适'),
    ('選', '选'),
    ('遲', '迟'),
    ('遷', '迁'),
    ('遺', '遗'),
    ('遼', '辽'),
    ('邁', '迈'),
    ('還', '还'),
    ('這', '这'),
    ('進', '进'),
    ('連', '连'),
    ('週', '周'),
    ('過', '过'),
    ('運', '运'),
    ('遞', '递'),
    ('鄰', '邻'),
    ('鄭', '郑'),
    ('郵', '邮'),
    ('醜', '丑'),
    ('釋', '释'),
    ('針', '针'),
    ('釣', '钓'),
    ('鈔', '钞'),
    ('鐘', '钟'),
    ('鋼', '钢'),
    ('鈉', '钠'),
    ('欽', '钦'),
    ('鈞', '钧'),
    ('錢', '钱'),
    ('鑽', '钻'),
    ('鐵', '铁'),
    ('鉛', '铅'),
    ('銀', '银'),
    ('銅', '铜'),
    ('銘', '铭'),
    ('銷', '销'),
    ('鎖', '锁'),
    ('銳', '锐'),
    ('錯', '错'),
    ('錫', '锡'),
    ('錦', '锦'),
    ('鍵', '键'),
    ('鍾', '钟'),
    ('鎮', '镇'),
    ('鏡', '镜'),
    ('長', '长'),
    ('門', '门'),
    ('閃', '闪'),
    ('閉', '闭'),
    ('閒', '闲'),
    ('間', '间'),
    ('悶', '闷'),
    ('閘', '闸'),
    ('鬧', '闹'),
    ('聞', '闻'),
    ('閣', '阁'),
    ('閥', '阀'),
    ('閱', '阅'),
    ('陰', '阴'),
    ('陣', '阵'),
    ('階', '阶'),
    ('際', '际'),
    ('陸', '陆'),
    ('陳', '陈'),
    ('險', '险'),
    ('隨', '随'),
    ('隱', '隐'),
    ('隸', '隶'),
    ('難', '难'),
    ('雜', '杂'),
    ('電', '电'),
    ('霧', '雾'),
    ('靜', '静'),
    ('頁', '页'),
    ('頂', '顶'),
    ('項', '项'),
    ('順', '顺'),
    ('須', '须'),
    ('預', '预'),
    ('領', '领'),
    ('頻', '频'),
    ('顆', '颗'),
    ('題', '题'),
    ('額', '额'),
    ('顏', '颜'),
    ('願', '愿'),
    ('顧', '顾'),
    ('風', '风'),
    ('飛', '飞'),
    ('飲', '饮'),
    ('飯', '饭'),
    ('飾', '饰'),
    ('飽', '饱'),
    ('餅', '饼'),
    ('館', '馆'),
    ('馬', '马'),
    ('馭', '驭'),
    ('馳', '驰'),
    ('駐', '驻'),
    ('駕', '驾'),
    ('駛', '驶'),
    ('騎', '骑'),
    ('騙', '骗'),
    ('騷', '骚'),
    ('驅', '驱'),
    ('驗', '验'),
    ('驚', '惊'),
    ('髮', '发'),
    ('鬱', '郁'),
    ('魚', '鱼'),
    ('魯', '鲁'),
    ('鮮', '鲜'),
    ('鳥', '鸟'),
    ('鳴', '鸣'),
    ('鴻', '鸿'),
    ('鹽', '盐'),
    ('麥', '麦'),
    ('黃', '黄'),
    ('齊', '齐'),
    ('齒', '齿'),
    ('齡', '龄'),
    ('龍', '龙'),
    ('龜', '龟'),
    ('係', '系'),
    ('裡', '里'),
    ('後', '后'),
    ('併', '并'),
    ('誌', '志'),
    ('蹤', '踪'),
    ('鑰', '钥'),
    ('註', '注'),
    ('夥', '伙'),
    ('彙', '汇'),
    ('機', '机'),
    ('軟', '软'),
    ('貼', '贴'),
    ('鏈', '链'),
    ('憑', '凭'),
    ('橋', '桥'),
    ('國', '国'),
    ('選', '选'),
];

/// Converts a single character using the T2S mapping and fullwidth-ASCII folding.
#[inline]
fn map_t2s_char(ch: char) -> char {
    match ch {
        '\u{3000}' => return ' ',
        '\u{FF01}'..='\u{FF5E}' => {
            if let Some(half) = char::from_u32((ch as u32) - 0xFEE0) {
                return half.to_ascii_lowercase();
            }
        }
        _ => {}
    }
    if ch.is_ascii() {
        return ch.to_ascii_lowercase();
    }
    // Check sorted table via linear-safe fallback or sorted binary search.
    // Note: `t2s_lookup` uses a static sorted table built lazily via `OnceLock` if needed,
    // or we keep a fast match/table. Let's use `OnceLock<Vec<(char, char)>>` sorted & deduped once!
    t2s_lookup(ch)
}

fn t2s_lookup(ch: char) -> char {
    use std::sync::OnceLock;
    static SORTED: OnceLock<Vec<(char, char)>> = OnceLock::new();
    let table = SORTED.get_or_init(|| {
        let mut v = T2S_TABLE.to_vec();
        v.sort_unstable_by_key(|&(k, _)| k);
        v.dedup_by_key(|entry| entry.0);
        v
    });
    match table.binary_search_by_key(&ch, |&(k, _)| k) {
        Ok(idx) => table[idx].1,
        Err(_) => ch.to_lowercase().next().unwrap_or(ch),
    }
}

/// Cross-strait Traditional (post-char-T2S) to Mainland Simplified phrase equivalences
/// for bilingual retrieval normalization (applied only to search/query tokens, never stored text).
const CROSS_STRAIT_PHRASES: &[(&str, &str)] = &[
    ("合约", "合同"),
    ("资料库", "数据库"),
    ("软体", "软件"),
    ("硬体", "硬件"),
    ("网路", "网络"),
    ("伺服器", "服务器"),
    ("记忆体", "内存"),
    ("非同步", "异步"),
    ("快取", "缓存"),
    ("专案", "项目"),
    ("模组", "模块"),
    ("栏位", "字段"),
    ("变数", "变量"),
    ("函式", "函数"),
    ("阵列", "数组"),
    ("递回", "递归"),
];

/// Normalizes ASCII case, fullwidth ASCII, Traditional-to-Simplified Chinese (T2S) characters,
/// and common cross-strait technical/financial terminology into `out`, reusing `out`'s allocation.
pub fn normalize_t2s_into(input: &str, out: &mut String) {
    out.clear();
    if input.is_ascii() {
        out.push_str(input);
        out.make_ascii_lowercase();
        return;
    }
    out.reserve(input.len());
    let mut maybe_cross_strait = false;
    for ch in input.chars() {
        let mapped = map_t2s_char(ch);
        if !maybe_cross_strait
            && matches!(
                mapped,
                '合' | '资'
                    | '软'
                    | '硬'
                    | '网'
                    | '伺'
                    | '记'
                    | '非'
                    | '快'
                    | '专'
                    | '模'
                    | '栏'
                    | '变'
                    | '函'
                    | '阵'
                    | '递'
            )
        {
            maybe_cross_strait = true;
        }
        out.push(mapped);
    }
    if maybe_cross_strait {
        for &(from, to) in CROSS_STRAIT_PHRASES {
            if out.contains(from) {
                *out = out.replace(from, to);
            }
        }
    }
}

/// Normalizes ASCII case, fullwidth ASCII, Traditional-to-Simplified Chinese (T2S) characters,
/// and common cross-strait technical/financial terminology so Simplified queries match Traditional
/// notes and vice versa across search, grep, and fallback synthesis.
#[must_use]
pub fn normalize_t2s(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    normalize_t2s_into(input, &mut out);
    out
}

/// Returns `true` if `ch` is a CJK Unified Ideograph.
#[inline]
#[must_use]
pub fn is_cjk(ch: char) -> bool {
    matches!(ch as u32, 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF)
}

/// Returns `true` if `ch` is a single-character Chinese function/particle stopword
/// that should not stand alone as a 1-character token (e.g. `与` in `RLRC与LC错配`).
#[inline]
#[must_use]
pub fn is_cjk_stop_char(ch: char) -> bool {
    matches!(
        ch,
        '的' | '了'
            | '吗'
            | '呢'
            | '吧'
            | '啊'
            | '与'
            | '和'
            | '及'
            | '或'
            | '在'
            | '中'
            | '为'
            | '是'
            | '有'
            | '对'
            | '把'
            | '被'
            | '给'
            | '让'
            | '从'
            | '到'
            | '于'
            | '按'
            | '以'
            | '之'
            | '其'
            | '此'
            | '也'
            | '都'
            | '就'
            | '而'
            | '但'
            | '若'
            | '如'
            | '何'
            | '哪'
            | '几'
            | '谁'
    )
}

/// Returns `true` if `w` is an English stopword or a common CJK question/connector bigram.
#[inline]
#[must_use]
pub fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "the"
            | "and"
            | "for"
            | "with"
            | "that"
            | "this"
            | "what"
            | "when"
            | "where"
            | "which"
            | "who"
            | "how"
            | "are"
            | "was"
            | "were"
            | "does"
            | "did"
            | "our"
            | "from"
            | "into"
            | "about"
            | "many"
            | "much"
            | "have"
            | "has"
            | "used"
            | "use"
            | "can"
            | "not"
            | "all"
            | "any"
            | "there"
            | "their"
            | "should"
            | "would"
            | "could"
            | "please"
            | "什么"
            | "多少"
            | "哪些"
            | "哪里"
            | "怎么"
            | "如何"
            | "是否"
            | "能否"
            | "可以"
            | "请问"
            | "分别"
            | "以及"
            | "或者"
            | "关于"
            | "根据"
            | "按照"
            | "是什么"
            | "是多少"
            | "有哪些"
            | "有什么"
            | "分别是"
    )
}

/// Strips Chinese interrogative/function phrases from a normalized query before extracting CJK bigrams
/// so question boilerplate (e.g. `是什么`, `规定了什么`, `分别是多少`) does not generate junk bigrams.
#[must_use]
pub fn strip_cjk_question_boilerplate(normalized: &str) -> String {
    const PHRASES: &[&str] = &[
        "分别是多少",
        "分别是什么",
        "规定了什么",
        "有什么规定",
        "有什么区别",
        "有哪些区别",
        "是什么意思",
        "怎么处理",
        "如何处理",
        "怎么计算",
        "如何计算",
        "是什么",
        "是多少",
        "有哪些",
        "有什么",
        "分别是",
        "请问",
        "怎么",
        "如何",
        "什么",
        "多少",
        "哪些",
        "哪里",
        "是否",
        "能否",
        "可以",
        "以及",
        "或者",
        "关于",
        "根据",
        "按照",
        "里的",
        "中的",
        "下的",
    ];
    let mut s = normalized.to_owned();
    for phrase in PHRASES {
        if s.contains(phrase) {
            s = s.replace(phrase, " ");
        }
    }
    s
}

/// Tokenizes normalized bilingual EN + CJK text into deduplicated tokens for queries and exact matching.
///
/// Handles:
/// - Mixed ASCII+CJK boundaries (`CSM摊销` -> `["csm", "摊销"]`, `RLRC与LC错配` -> `["rlrc", "lc", "错配"]`)
/// - Trailing/leading sentence punctuation on ASCII tokens (`PAA.` -> `paa`, `40.` -> `40`)
/// - Dotfiles (`.env` stays `.env`)
/// - Compound ASCII identifiers (`LRC-LC`, `ERR_PG_POOL_4291`, `credentials.json`): emits both full token
///   and non-stopword alphanumeric sub-parts (`>= 2` chars) when split on `-`, `_`, or `.`.
#[must_use]
pub fn tokenize_bilingual(normalized: &str) -> Vec<String> {
    let mut tokens = tokenize_bilingual_with_dups(normalized);
    let mut seen = HashSet::new();
    tokens.retain(|t| seen.insert(t.clone()));
    tokens
}

/// Pure grammatical particles that never form technical compound nouns and can safely split CJK runs
/// to prevent junk cross-particle bigrams (e.g. `司的`, `的太`).
#[inline]
fn is_cjk_split_particle(ch: char) -> bool {
    matches!(ch, '的' | '了' | '吗' | '呢' | '吧' | '啊')
}

/// Returns `true` if `tok` is a pure single-dot ASCII decimal number (e.g. `"0.120"`, `"3.14"`),
/// which should stay atomic rather than splitting fractional digits into spurious sub-tokens like `"120"`.
#[inline]
#[must_use]
fn is_pure_decimal_number(tok: &str) -> bool {
    let mut dot_count = 0usize;
    let mut has_digit = false;
    for b in tok.bytes() {
        if b == b'.' {
            dot_count += 1;
            if dot_count > 1 {
                return false;
            }
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else {
            return false;
        }
    }
    dot_count == 1 && has_digit
}

/// Returns `true` if `tok` is a compound ASCII identifier (e.g. `"cr-019"`, `"v_floor"`,
/// `"jp_new_nisa"`, `"sa-east-1"`, `"credentials.json"`) that emits sub-tokens alongside the full
/// atomic token during tokenization. Excludes dotfiles (`.env`) and pure decimal numbers (`0.120`).
#[inline]
#[must_use]
pub fn is_compound_identifier(tok: &str) -> bool {
    let is_dotfile =
        tok.starts_with('.') && tok.len() >= 2 && tok[1..].chars().next().is_some_and(|c| c.is_ascii_alphabetic());
    !is_dotfile && tok.is_ascii() && tok.contains(['-', '_', '.']) && !is_pure_decimal_number(tok)
}

/// Tokenizes normalized bilingual EN + CJK text preserving term frequency duplicates for BM25 indexing.
#[must_use]
pub fn tokenize_bilingual_with_dups(normalized: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut latin = String::new();
    let mut cjk_run: Vec<char> = Vec::new();

    let flush_latin = |buf: &mut String, out: &mut Vec<String>| {
        if buf.is_empty() {
            return;
        }
        let raw = std::mem::take(buf);
        // Preserve dotfiles like `.env`, `.env.local`, `.kb-rag-ignore`.
        let is_dotfile =
            raw.starts_with('.') && raw.len() >= 2 && raw[1..].chars().next().is_some_and(|c| c.is_ascii_alphabetic());
        let cleaned = if is_dotfile {
            raw.trim_end_matches(['.', '-', '_'])
        } else {
            raw.trim_matches(['.', '-', '_'])
        };
        if cleaned.len() >= 2 && !is_stopword(cleaned) {
            out.push(cleaned.to_owned());
            // Emit sub-tokens for compound hyphenated/underscored/dotted identifiers
            // (e.g. `lrc-lc` -> `lrc`, `lc`; `cr-019` -> `cr`, `019`; `v_floor` -> `floor`;
            // `jp_new_nisa` -> `jp`, `new`, `nisa`), while keeping pure decimal numbers
            // (e.g. `0.120`) atomic so fractional digits never emit noisy sub-tokens (`120`).
            if is_compound_identifier(cleaned) {
                for part in cleaned.split(['-', '_', '.']) {
                    if part.len() >= 2 && part != cleaned && !is_stopword(part) {
                        out.push(part.to_owned());
                    }
                }
            }
        }
    };

    let flush_cjk = |run: &mut Vec<char>, out: &mut Vec<String>| {
        if run.len() == 1 {
            if !is_cjk_stop_char(run[0]) {
                out.push(run[0].to_string());
            }
        } else if run.len() >= 2 {
            for win in run.windows(2) {
                let mut s = String::with_capacity(6);
                s.push(win[0]);
                s.push(win[1]);
                if !is_stopword(&s) {
                    out.push(s);
                }
            }
        }
        run.clear();
    };

    for ch in normalized.chars() {
        if is_cjk(ch) {
            flush_latin(&mut latin, &mut tokens);
            if is_cjk_split_particle(ch) {
                flush_cjk(&mut cjk_run, &mut tokens);
            } else {
                cjk_run.push(ch);
            }
        } else if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            flush_cjk(&mut cjk_run, &mut tokens);
            latin.push(ch);
        } else {
            flush_latin(&mut latin, &mut tokens);
            flush_cjk(&mut cjk_run, &mut tokens);
        }
    }
    flush_latin(&mut latin, &mut tokens);
    flush_cjk(&mut cjk_run, &mut tokens);
    tokens
}

/// Tokenizes a normalized line into a `HashSet` of exact tokens (ASCII words/identifiers + CJK bigrams)
/// so ASCII token checks never false-match substrings (e.g. `"sap"` inside `"disappear"`, `"lc"` inside `"welcome"`).
#[must_use]
pub fn tokenize_line_set(normalized: &str) -> HashSet<String> {
    tokenize_bilingual_with_dups(normalized).into_iter().collect()
}

/// Returns `true` if `token` matches `line_norm` / `line_tokens`:
/// - Purely ASCII tokens require exact membership in `line_tokens` (or exact dotfile/identifier match)
///   so `"sap"` never matches `"disappear"` and `"ifrs18"` never matches `"ifrs17"`.
/// - CJK tokens match via substring on `line_norm` (or membership in `line_tokens`).
#[inline]
#[must_use]
pub fn token_matches_line(token: &str, line_norm: &str, line_tokens: &HashSet<String>) -> bool {
    if token.is_ascii() {
        line_tokens.contains(token)
    } else {
        line_tokens.contains(token) || line_norm.contains(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t2s_normalizes_enterprise_and_ifrs_traditional_terms() {
        assert_eq!(normalize_t2s("合約服務邊際"), "合同服务边际");
        assert_eq!(normalize_t2s("虧損合同與風險調整"), "亏损合同与风险调整");
        assert_eq!(normalize_t2s("攤銷與適用條件"), "摊销与适用条件");
        assert_eq!(normalize_t2s("負債餘額與貼現率"), "负债余额与贴现率");
        assert_eq!(
            normalize_t2s("繁體中文資料庫索引與備份設計"),
            "繁体中文数据库索引与备份设计"
        );
        assert_eq!(normalize_t2s("ＩＦＲＳ１７"), "ifrs17");

        // Ensure every CROSS_STRAIT_PHRASES source phrase is matched by `normalize_t2s_into`'s fast guard.
        let mut scratch = String::new();
        for &(from, to) in CROSS_STRAIT_PHRASES {
            normalize_t2s_into(from, &mut scratch);
            assert_eq!(scratch, to, "cross-strait phrase {from} must normalize to {to}");
        }
    }

    #[test]
    fn tokenizes_mixed_ascii_cjk_and_compounds_cleanly() {
        let t1 = tokenize_bilingual(&normalize_t2s("CSM摊销"));
        assert_eq!(t1, vec!["csm", "摊销"]);

        let t2 = tokenize_bilingual(&normalize_t2s("RLRC与LC错配"));
        assert_eq!(t2, vec!["rlrc", "lc", "错配"]);

        let t3 = tokenize_bilingual(&normalize_t2s("PAA适用条件"));
        assert_eq!(t3, vec!["paa", "适用", "用条", "条件"]);

        let t4 = tokenize_bilingual(&normalize_t2s("LRC-LC mismatch in PAA."));
        assert!(t4.contains(&"lrc-lc".to_string()));
        assert!(t4.contains(&"lrc".to_string()));
        assert!(t4.contains(&"lc".to_string()));
        assert!(t4.contains(&"paa".to_string()));
        assert!(!t4.contains(&"paa.".to_string()));

        let t5 = tokenize_bilingual(&normalize_t2s("读取 .env 和 credentials.json"));
        assert!(t5.contains(&".env".to_string()));
        assert!(t5.contains(&"credentials.json".to_string()));

        // Preserves real CJK compounds containing characters like 中/有/与.
        let t6 = tokenize_bilingual(&normalize_t2s("中文召回率与有效参与合同"));
        assert!(t6.contains(&"中文".to_string()));
        assert!(t6.contains(&"有效".to_string()));
        assert!(t6.contains(&"参与".to_string()));
    }

    #[test]
    fn preserves_atomic_identifiers_alongside_subtokens_and_keeps_decimals_atomic() {
        let cr = tokenize_bilingual(&normalize_t2s("CR-019"));
        assert_eq!(cr, vec!["cr-019", "cr", "019"]);
        assert!(is_compound_identifier("cr-019"));

        let vfloor = tokenize_bilingual(&normalize_t2s("V_floor = 0.120"));
        assert_eq!(vfloor, vec!["v_floor", "floor", "0.120"]);
        assert!(is_compound_identifier("v_floor"));
        assert!(!is_compound_identifier("0.120"));
        assert!(!vfloor.contains(&"120".to_string()));

        let nisa = tokenize_bilingual(&normalize_t2s("jp_new_nisa"));
        assert_eq!(nisa, vec!["jp_new_nisa", "jp", "new", "nisa"]);
        assert!(is_compound_identifier("jp_new_nisa"));

        assert!(!is_compound_identifier(".env"));
        assert!(!is_compound_identifier("plain"));
    }

    #[test]
    fn exact_ascii_token_matching_avoids_substring_false_positives() {
        let line = normalize_t2s("Welcome to the environment where errors disappear quickly under IFRS17.");
        let set = tokenize_line_set(&line);
        assert!(token_matches_line("ifrs17", &line, &set));
        assert!(!token_matches_line("ifrs18", &line, &set));
        assert!(!token_matches_line("sap", &line, &set));
        assert!(!token_matches_line("lc", &line, &set));
        assert!(!token_matches_line(".env", &line, &set));
    }
}
