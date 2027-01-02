package GuangZhouMetroSchedule;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.alibaba.fastjson.serializer.SerializerFeature;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.*;

public class GzmtrDailyPipeline {

    // ================= 从环境变量读取的敏感配置（GitHub Secrets 注入） =================
    private static final String API_CODE = requireEnv("GZMTR_API_CODE");
    private static final String ARRIVAL_KEY_PREFIX = requireEnv("GZMTR_ARRIVAL_KEY_PREFIX");
    private static final String AES_PASSWORD = requireEnv("GZMTR_AES_PASSWORD");
    private static final String STATION_LIST_URL = requireEnv("GZMTR_STATION_LIST_URL");
    private static final String ARRIVAL_TIME_BASE_URL = requireEnv("GZMTR_ARRIVAL_TIME_BASE_URL");
    private static final byte[] ARRIVAL_IV = requireEnv("GZMTR_ARRIVAL_IV").getBytes(StandardCharsets.US_ASCII);

    // IV 长度校验：AES 块大小固定 16 字节，长度不对直接启动失败
    static {
        if (ARRIVAL_IV.length != 16) {
            throw new IllegalStateException("GZMTR_ARRIVAL_IV 必须为 16 字节（ASCII 字符），当前为 " + ARRIVAL_IV.length + " 字节");
        }
    }

    // ================= 路径（Actions 中使用相对路径） =================
    // 强制使用上海时区，确保无论服务器在哪个时区，拿到的都是北京时间
    private static final ZoneId ZONE_SHANGHAI = ZoneId.of("Asia/Shanghai");
    private static final String TODAY_STR = LocalDate.now(ZONE_SHANGHAI).toString();

    private static final Path BASE_DIR = Paths.get("data");
    private static final Path RAW_DIR = BASE_DIR.resolve("raw").resolve(TODAY_STR);
    private static final Path SIMPLIFIED_DIR = BASE_DIR.resolve("simplified").resolve(TODAY_STR);
    private static final Path ENCRYPTED_DIR = BASE_DIR.resolve("enc").resolve("latest");

    // AES-GCM 参数
    private static final int SALT_LEN = 16;
    private static final int IV_LEN = 12;
    private static final int ITERATIONS = 32;
    private static final int KEY_BITS = 256;
    private static final int TAG_BITS = 128;
    private static final boolean USE_BASE64 = true;

    public static void main(String[] args) {
        try {
            runPipeline();
            System.out.println("🎉 全部流程执行完毕。");
        } catch (Exception e) {
            System.err.println("💥 流水线失败: " + e.getMessage());
            e.printStackTrace();
            System.exit(1); // 让 Actions 步骤标记为失败
        }
    }

    private static void runPipeline() throws Exception {
        // ---------- 阶段 1：抓取 & 解密 ----------
        System.out.println("========== 阶段 1/3：抓取并解密 ==========");
        Files.createDirectories(RAW_DIR);
        Set<String> stationNos = fetchAllStationNos();
        if (stationNos.isEmpty()) {
            throw new IllegalStateException("未获取到站点列表");
        }

        for (String stationNo : stationNos) {
            try {
                fetchAndDecryptOne(stationNo, RAW_DIR);
            } catch (Exception e) {
                System.err.println("⚠️ 站点 " + stationNo + " 抓取失败，跳过: " + e.getMessage());
            }
            // 轻微延迟，避免给 API 造成过大压力
            Thread.sleep(300);
        }

        // ---------- 阶段 2：简化数据 ----------
        System.out.println("========== 阶段 2/3：简化数据 ==========");
        Files.createDirectories(SIMPLIFIED_DIR);
        File[] rawFiles = RAW_DIR.toFile().listFiles(new java.io.FilenameFilter() {
            @Override
            public boolean accept(File dir, String name) {
                return name.endsWith(".json");
            }
        });
        if (rawFiles == null || rawFiles.length == 0) {
            throw new IllegalStateException("raw 目录下没有 JSON 文件，无法简化");
        }
        SpecialTrainNoData special = collectSpecialTrainNos(rawFiles);
        int simplifiedCount = 0;
        for (File f : rawFiles) {
            try {
                processFile(f, SIMPLIFIED_DIR.toFile(), special);
                simplifiedCount++;
            } catch (Exception e) {
                System.err.println("⚠️ 简化 " + f.getName() + " 失败: " + e.getMessage());
            }
        }
        System.out.println("✅ 简化完成，成功 " + simplifiedCount + " 个文件");

        // ---------- 阶段 3：AES 加密 ----------
        System.out.println("========== 阶段 3/3：AES 加密 ==========");
        Files.createDirectories(ENCRYPTED_DIR);

        File[] oldEncFiles = ENCRYPTED_DIR.toFile().listFiles();
        if (oldEncFiles != null) {
            for (File oldFile : oldEncFiles) {
                if (oldFile.isFile()) {
                    oldFile.delete();
                }
            }
        }

        final List<Path> toEncrypt = new ArrayList<Path>();
        Files.walkFileTree(SIMPLIFIED_DIR, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (attrs.isRegularFile() && file.toString().endsWith(".json")) {
                    toEncrypt.add(file);
                }
                return FileVisitResult.CONTINUE;
            }
        });
        Collections.sort(toEncrypt);
        int encOk = 0;
        for (Path src : toEncrypt) {
            Path rel = SIMPLIFIED_DIR.relativize(src);
            Path dst = ENCRYPTED_DIR.resolve(rel.toString().replace(".json", ".enc"));
            try {
                Files.createDirectories(dst.getParent());
                encryptFile(src, dst);
                encOk++;
            } catch (Exception e) {
                System.err.println("⚠️ 加密 " + rel + " 失败: " + e.getMessage());
            }
        }
        System.out.println("✅ 加密完成，成功 " + encOk + " 个文件，输出目录: " + ENCRYPTED_DIR);

        // ---------- 阶段 4：生成 latest_date 文件 ----------
        String todayStr = TODAY_STR; // 使用前面定义的北京时间
        Path dateFile = Paths.get("latest_date"); // 默认在项目根目录
        Files.write(dateFile, todayStr.getBytes(StandardCharsets.UTF_8));
        System.out.println("✅ 已在根目录生成 latest_date 文件，内容为: " + todayStr);
    }

    // ================= 阶段 1 实现 =================
    private static Set<String> fetchAllStationNos() throws Exception {
        Set<String> stationNos = new LinkedHashSet<String>();
        String response = sendGetRequest(STATION_LIST_URL);
        JSONObject root = JSON.parseObject(response);
        JSONObject result = root.getJSONObject("result");
        if (result == null) {
            return stationNos;
        }
        String stationJson = result.getString("station");
        if (stationJson == null || stationJson.isEmpty()) {
            return stationNos;
        }
        JSONArray lines = JSON.parseObject(stationJson).getJSONArray("lines");
        if (lines != null) {
            for (int i = 0; i < lines.size(); i++) {
                JSONArray list = lines.getJSONObject(i).getJSONArray("stationList");
                if (list == null) {
                    continue;
                }
                for (int j = 0; j < list.size(); j++) {
                    String no = list.getJSONObject(j).getString("stationNo");
                    if (no != null && !no.isEmpty()) {
                        stationNos.add(no);
                    }
                }
            }
        }
        return stationNos;
    }

    private static void fetchAndDecryptOne(String stationNo, Path saveDir) throws Exception {
        // 基础 URL 来自 Secret，查询参数在代码中拼接
        String url = ARRIVAL_TIME_BASE_URL + "?stationNo=" + stationNo + "&code=" + API_CODE;
        String response = sendGetRequest(url);
        JSONObject root = JSON.parseObject(response);
        if (!"0".equals(root.getString("retcode"))) {
            throw new IOException("retcode=" + root.getString("retcode") + ", err=" + root.getString("errMsg"));
        }
        JSONObject resultObj = root.getJSONObject("result");
        if (resultObj == null) {
            throw new IOException("result 为空");
        }
        String ciphertext = resultObj.getString("result");
        if (ciphertext == null || ciphertext.isEmpty()) {
            throw new IOException("密文为空");
        }

        String plainText = decryptArrivalTime(ciphertext, stationNo);
        JSONObject decrypted = JSON.parseObject(plainText);
        String oriStationC = extractOriStationC(decrypted);
        if (oriStationC == null || oriStationC.isEmpty()) {
            oriStationC = stationNo;
        }

        int stationInt = -1;
        try {
            stationInt = Integer.parseInt(stationNo);
        } catch (NumberFormatException ignored) {
        }
        String fileName = oriStationC + ((stationInt == 716 || stationInt == 729) ? "（有轨）" : "") + ".json";

        Path out = saveDir.resolve(fileName);
        Files.write(out, plainText.getBytes(StandardCharsets.UTF_8));
        System.out.println("  ✅ " + stationNo + " -> " + out.getFileName());
    }

    private static String decryptArrivalTime(String ciphertextB64, String stationNo) throws Exception {
        String keyMaterial = ARRIVAL_KEY_PREFIX + stationNo;
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] md5Bytes = md.digest(keyMaterial.getBytes(StandardCharsets.UTF_8));

        StringBuilder hexString = new StringBuilder();
        for (byte b : md5Bytes) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hex);
        }
        byte[] keyBytes = hexString.toString().getBytes(StandardCharsets.US_ASCII);

        byte[] cipherBytes = Base64.getDecoder().decode(ciphertextB64.replaceAll("\\s", ""));

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new IvParameterSpec(ARRIVAL_IV));
        String plain = new String(cipher.doFinal(cipherBytes), StandardCharsets.UTF_8);
        return plain.replace("\uFEFF", "").replaceAll("[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F\\x7F]", "").trim();
    }

    private static String extractOriStationC(JSONObject json) {
        for (String line : json.keySet()) {
            JSONObject lineObj = json.getJSONObject(line);
            for (String dir : lineObj.keySet()) {
                JSONArray trains = lineObj.getJSONArray(dir);
                if (trains != null && !trains.isEmpty()) {
                    JSONObject first = trains.getJSONObject(0);
                    if (first.containsKey("oriStationC")) {
                        return first.getString("oriStationC");
                    }
                }
            }
        }
        return null;
    }

    // ================= 阶段 2：简化 =================

    private static class SpecialTrainNoData {
        Set<String> outerKeyTrainNos = new HashSet<String>();
        Set<String> outerTargetTrainNos = new HashSet<String>();
        Set<String> innerKeyTrainNos = new HashSet<String>();
        Set<String> innerAdjustedTrainNos = new HashSet<String>();
        // 避让快车检测：key 为 "线路id|trainNo"，值为避让车站名 / time2-time1 差值（秒）
        // 覆盖 18号线 沙溪/龙潭、14号线 钟落潭、21号线 金坑/山田
        Map<String, String> avoidStation = new HashMap<String, String>();
        Map<String, Integer> avoidDiff = new HashMap<String, Integer>();
    }

    // 参与避让检测的线路：线路id -> 检测车站集合
    private static final Map<String, Set<String>> AVOID_STATIONS = new HashMap<String, Set<String>>();
    // 线路站序（index 沿用 stations.json 中的先后次序）：线路id -> (站名 -> index)
    private static final Map<String, Map<String, Integer>> LINE_ORDERS = new HashMap<String, Map<String, Integer>>();

    private static Map<String, Integer> buildOrder(String... nameIndexPairs) {
        Map<String, Integer> m = new LinkedHashMap<String, Integer>();
        for (int i = 0; i < nameIndexPairs.length; i += 2) {
            m.put(nameIndexPairs[i], Integer.parseInt(nameIndexPairs[i + 1]));
        }
        return m;
    }

    static {
        AVOID_STATIONS.put("18", new HashSet<String>(Arrays.asList("沙溪", "龙潭")));
        AVOID_STATIONS.put("14", new HashSet<String>(Arrays.asList("钟落潭")));
        AVOID_STATIONS.put("21", new HashSet<String>(Arrays.asList("金坑", "山田")));

        LINE_ORDERS.put("18", buildOrder(
            "冼村", "10", "磨碟沙", "20", "龙潭", "30", "沙溪", "40",
            "南村万博", "50", "番禺广场", "60", "横沥", "70", "万顷沙", "80"));
        LINE_ORDERS.put("14", buildOrder(
            "东风", "10", "从化客运站", "20", "赤草", "30", "神岗", "40",
            "太平", "50", "新和", "60", "马沥", "70", "钟落潭", "80",
            "竹料", "90", "太和", "100", "夏良", "110", "白云东平", "120", "嘉禾望岗", "130"));
        LINE_ORDERS.put("21", buildOrder(
            "天河公园", "20", "棠东", "30", "黄村", "40", "大观南路", "50",
            "天河智慧城", "60", "神舟路", "70", "科学城", "80", "苏元", "90",
            "水西", "100", "长平", "110", "金坑", "120", "镇龙西", "130",
            "镇龙", "140", "中新", "150", "坑贝", "160", "凤岗", "170",
            "朱村", "180", "山田", "190", "钟岗", "200", "增城广场", "210"));
    }

    private static SpecialTrainNoData collectSpecialTrainNos(File[] files) {
        Set<String> datangOuter = new HashSet<String>();
        Set<String> longtanOuter = new HashSet<String>();
        Set<String> pazhouInner = new HashSet<String>();
        Set<String> chishaInner = new HashSet<String>();
        Map<String, String> avoidStationMap = new HashMap<String, String>();
        Map<String, Integer> avoidDiffMap = new HashMap<String, Integer>();

        for (File file : files) {
            String stationName = getStationName(file);
            try {
                JSONObject root = JSON.parseObject(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8));
                if ("大塘".equals(stationName)) {
                    collectTrainNos(root, "11", "0", datangOuter);
                } else if ("龙潭".equals(stationName)) {
                    collectTrainNos(root, "11", "0", longtanOuter);
                } else if ("琶洲".equals(stationName)) {
                    collectTrainNos(root, "11", "1", pazhouInner);
                } else if ("赤沙".equals(stationName)) {
                    collectTrainNos(root, "11", "1", chishaInner);
                }
                for (Map.Entry<String, Set<String>> entry : AVOID_STATIONS.entrySet()) {
                    if (entry.getValue().contains(stationName)) {
                        collectAvoid(root, entry.getKey(), stationName, avoidStationMap, avoidDiffMap);
                    }
                }
            } catch (Exception e) {
                System.err.println("⚠️ 预处理 " + file.getName() + " 失败: " + e.getMessage());
            }
        }

        SpecialTrainNoData data = new SpecialTrainNoData();
        data.avoidStation = avoidStationMap;
        data.avoidDiff = avoidDiffMap;
        for (String t : datangOuter) {
            if (!longtanOuter.contains(t)) {
                data.outerKeyTrainNos.add(t);
            }
        }
        for (String t : data.outerKeyTrainNos) {
            String a = adjustTrainNo(t, -2);
            if (a != null) {
                data.outerTargetTrainNos.add(a);
            }
        }
        for (String t : pazhouInner) {
            if (!chishaInner.contains(t)) {
                data.innerKeyTrainNos.add(t);
            }
        }
        for (String t : data.innerKeyTrainNos) {
            String a = adjustTrainNo(t, -2);
            if (a != null) {
                data.innerAdjustedTrainNos.add(a);
            }
        }
        return data;
    }

    private static void collectTrainNos(JSONObject root, String lineId, String dir, Set<String> target) {
        JSONObject lineObj = root.getJSONObject(lineId);
        if (lineObj == null) {
            return;
        }
        JSONArray trains = lineObj.getJSONArray(dir);
        if (trains == null) {
            return;
        }
        for (int i = 0; i < trains.size(); i++) {
            JSONObject train = trains.getJSONObject(i);
            if (train != null) {
                String no = train.getString("trainNo");
                if (no != null) {
                    target.add(no);
                }
            }
        }
    }

    // 在检测站文件中扫描指定线路，time2-time1 >= 100 的列车记录 "线路id|trainNo" -> 避让站与差值
    private static void collectAvoid(JSONObject root, String lineId, String stationName,
                                     Map<String, String> stationMap,
                                     Map<String, Integer> diffMap) {
        JSONObject lineObj = root.getJSONObject(lineId);
        if (lineObj == null) {
            return;
        }
        for (String dir : lineObj.keySet()) {
            JSONArray trains = lineObj.getJSONArray(dir);
            if (trains == null) {
                continue;
            }
            for (int i = 0; i < trains.size(); i++) {
                JSONObject train = trains.getJSONObject(i);
                if (train == null) {
                    continue;
                }
                String trainNo = train.getString("trainNo");
                if (trainNo == null) {
                    continue;
                }
                int time1 = train.getIntValue("time1");
                int time2 = train.getIntValue("time2");
                int diff = Math.abs(time2 - time1);
                if (diff >= 100) {
                    String key = lineId + "|" + trainNo;
                    stationMap.put(key, stationName);
                    diffMap.put(key, diff);
                }
            }
        }
    }

    private static String adjustTrainNo(String trainNo, int delta) {
        if (trainNo == null || !trainNo.matches("\\d+")) {
            return null;
        }
        try {
            long n = Long.parseLong(trainNo) + delta;
            if (n < 0) {
                return null;
            }
            return String.format("%0" + trainNo.length() + "d", n);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static void processFile(File file, File outDir, SpecialTrainNoData special) throws Exception {
        JSONObject root = JSON.parseObject(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8));
        String stationName = getStationName(file);

        for (String lineId : root.keySet()) {
            JSONObject directions = root.getJSONObject(lineId);
            if (directions == null) {
                continue;
            }

            // Java 8：传统 switch 语句
            String mappedLineId;
            switch (lineId) {
                case "30":
                    mappedLineId = "3北";
                    break;
                case "32":
                    mappedLineId = "14支";
                    break;
                case "42":
                    mappedLineId = "佛2";
                    break;
                case "43":
                    mappedLineId = "佛3";
                    break;
                case "60":
                    mappedLineId = "广佛";
                    break;
                case "61":
                    mappedLineId = "TNH1";
                    break;
                case "99":
                    mappedLineId = "12";
                    break;
                default:
                    mappedLineId = lineId;
                    break;
            }

            JSONArray simplified = new JSONArray();
            String oriStationC = "";
            for (String dir : directions.keySet()) {
                JSONArray trains = directions.getJSONArray(dir);
                if (trains == null) {
                    continue;
                }
                for (int i = 0; i < trains.size(); i++) {
                    JSONObject train = trains.getJSONObject(i);
                    if (oriStationC.isEmpty()) {
                        oriStationC = train.getString("oriStationC");
                    }
                    String trainNo = train.getString("trainNo");
                    String directionValue = train.getString("trainNoStationC");
                    String desStationC = train.getString("desStationC");

                    if ("11".equals(lineId) && "0".equals(dir)) {
                        if ("大塘".equals(stationName) || "上涌".equals(stationName)) {
                            if (special.outerKeyTrainNos.contains(trainNo)) {
                                directionValue = "龙潭";
                            }
                        } else if (!"龙潭".equals(stationName)) {
                            if (special.outerTargetTrainNos.contains(trainNo)) {
                                directionValue = "龙潭";
                            }
                        }
                    } else if ("11".equals(lineId) && "1".equals(dir)) {
                        if ("龙潭".equals(stationName) || "大塘".equals(stationName)) {
                            if (special.innerAdjustedTrainNos.contains(trainNo)) {
                                directionValue = "赤沙";
                            }
                        } else if (!"赤沙".equals(stationName)) {
                            if (special.innerKeyTrainNos.contains(trainNo)) {
                                directionValue = "赤沙";
                            }
                        }
                    }

                    JSONObject st = new JSONObject(true);
                    st.put("a", train.getString("directionStationC"));
                    st.put("b", directionValue);
                    st.put("c", desStationC);
                    st.put("d", trainNo != null && trainNo.toUpperCase().startsWith("K"));
                    st.put("e", train.getIntValue("time1"));
                    st.put("f", train.getIntValue("time2"));
                    st.put("g", train.getIntValue("time3"));
                    st.put("h", trainNo);
                    if (AVOID_STATIONS.containsKey(lineId)) {
                        String avoidKey = lineId + "|" + trainNo;
                        String avoidStation = trainNo != null ? special.avoidStation.get(avoidKey) : null;
                        if (avoidStation != null
                            && isBeforeOrAtAvoidStation(lineId, stationName, desStationC, avoidStation)) {
                            st.put("i", avoidStation);
                            st.put("j", special.avoidDiff.get(avoidKey));
                        } else {
                            st.put("i", null);
                            st.put("j", null);
                        }
                    }
                    simplified.add(st);
                }
            }
            if (oriStationC.isEmpty()) {
                oriStationC = stationName;
            }
            if (!simplified.isEmpty()) {
                File out = new File(outDir, mappedLineId + "_" + oriStationC + ".json");
                Files.write(out.toPath(), JSON.toJSONString(simplified, SerializerFeature.PrettyFormat, SerializerFeature.WriteMapNullValue)
                                              .getBytes(StandardCharsets.UTF_8));
            }
        }
    }

    private static String getStationName(File f) {
        String n = f.getName();
        int d = n.lastIndexOf('.');
        return d >= 0 ? n.substring(0, d) : n;
    }

    // 判断当前站点 stationName 处的列车（开往终点方向 destStationC）是否尚未到达或正处于避让站 avoidStation
    private static boolean isBeforeOrAtAvoidStation(String lineId, String stationName, String destStationC, String avoidStation) {
        if (stationName == null || avoidStation == null) {
            return false;
        }
        if (stationName.equals(avoidStation)) {
            return true; // 等于避让站
        }
        Map<String, Integer> order = LINE_ORDERS.get(lineId);
        if (order == null) {
            return false;
        }
        Integer cur = order.get(stationName);
        Integer dest = order.get(destStationC);
        Integer avoid = order.get(avoidStation);
        if (cur == null || dest == null || avoid == null) {
            return false;
        }
        if (dest < cur) {
            return avoid <= cur;   // 向序号减小方向运行，避让站在前方（含相等）
        }
        if (dest > cur) {
            return avoid >= cur;   // 向序号增大方向运行
        }
        return false;
    }

    // ================= 阶段 3：AES-GCM 加密 =================

    private static void encryptFile(Path src, Path dst) throws Exception {
        Path tmp = Files.createTempFile(dst.getParent(), ".enc-", ".tmp");
        boolean moved = false;
        try {
            InputStream in = new BufferedInputStream(Files.newInputStream(src));
            OutputStream fileOut = new BufferedOutputStream(Files.newOutputStream(tmp));
            OutputStream out = USE_BASE64 ? Base64.getEncoder().wrap(fileOut) : fileOut;
            try {
                SecureRandom rnd = new SecureRandom();
                byte[] salt = new byte[SALT_LEN];
                byte[] iv = new byte[IV_LEN];
                rnd.nextBytes(salt);
                rnd.nextBytes(iv);

                SecretKey key = deriveKey(AES_PASSWORD, salt);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));

                out.write(salt);
                out.write(iv);
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = in.read(buf)) != -1) {
                    byte[] chunk = cipher.update(buf, 0, n);
                    if (chunk != null) {
                        out.write(chunk);
                    }
                }
                byte[] last = cipher.doFinal();
                if (last != null) {
                    out.write(last);
                }
            } finally {
                out.close();
                fileOut.close();
                in.close();
            }

            Files.move(tmp, dst, StandardCopyOption.REPLACE_EXISTING);
            moved = true;
        } finally {
            if (!moved) {
                Files.deleteIfExists(tmp);
            }
        }
    }

    private static SecretKey deriveKey(String password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, KEY_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    // ================= 工具 =================

    private static String sendGetRequest(String urlStr) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
        conn.setRequestMethod("GET");
        conn.setConnectTimeout(8000);
        conn.setReadTimeout(8000);
        conn.setRequestProperty("User-Agent", "Mozilla/5.0 MicroMessenger/8.0.0");
        try {
            BufferedReader r = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
            try {
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = r.readLine()) != null) {
                    sb.append(line);
                }
                return sb.toString();
            } finally {
                r.close();
            }
        } finally {
            conn.disconnect();
        }
    }

    private static String requireEnv(String name) {
        String v = System.getenv(name);
        if (v == null || v.trim().isEmpty()) {
            throw new IllegalStateException("缺少环境变量 " + name + "，请在 GitHub Secrets 中配置并注入");
        }
        return v;
    }
}