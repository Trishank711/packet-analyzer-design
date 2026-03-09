package com.packetanalyzer;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class Rules {
    private final Set<Integer> blockedIps = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private final Set<AppType> blockedApps = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private final List<String> blockedDomains = Collections.synchronizedList(new ArrayList<>());

    public void blockIP(String ip) {
        blockedIps.add(parseIp(ip));
        System.out.println("[Rules] Blocked IP: " + ip);
    }

    public void blockApp(String appName) {
        for (AppType type : AppType.values()) {
            if (type.toString().equalsIgnoreCase(appName)) {
                blockedApps.add(type);
                System.out.println("[Rules] Blocked app: " + appName);
                return;
            }
        }
        System.err.println("[Rules] Unknown app: " + appName);
    }

    public void blockDomain(String domain) {
        blockedDomains.add(domain);
        System.out.println("[Rules] Blocked domain: " + domain);
    }

    public boolean isBlocked(int srcIp, AppType app, String sni) {
        if (blockedIps.contains(srcIp)) return true;
        if (blockedApps.contains(app)) return true;
        
        if (sni != null && !sni.isEmpty()) {
            synchronized (blockedDomains) {
                for (String dom : blockedDomains) {
                    if (sni.contains(dom)) return true;
                }
            }
        }
        return false;
    }

    private int parseIp(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return 0;
        
        int result = 0;
        for (int i = 0; i < 4; i++) {
            result |= (Integer.parseInt(parts[i]) & 0xFF) << (i * 8);
        }
        return result;
    }
}
