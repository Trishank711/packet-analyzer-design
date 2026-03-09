package com.packetanalyzer;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

public class Main {
    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        DpiEngine.Config config = new DpiEngine.Config();
        List<Consumer<DpiEngine>> actions = new ArrayList<>();

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if (arg.equals("--block-ip") && i + 1 < args.length) {
                String val = args[++i];
                actions.add(e -> e.blockIP(val));
            } else if (arg.equals("--block-app") && i + 1 < args.length) {
                String val = args[++i];
                actions.add(e -> e.blockApp(val));
            } else if (arg.equals("--block-domain") && i + 1 < args.length) {
                String val = args[++i];
                actions.add(e -> e.blockDomain(val));
            } else if (arg.equals("--lbs") && i + 1 < args.length) {
                config.numLbs = Integer.parseInt(args[++i]);
            } else if (arg.equals("--fps") && i + 1 < args.length) {
                config.fpsPerLb = Integer.parseInt(args[++i]);
            } else if (arg.equals("--verbose")) {
                // verbose
            }
        }

        DpiEngine engine = new DpiEngine(config);
        
        // Apply blocking rules
        for (Consumer<DpiEngine> action : actions) {
            action.accept(engine);
        }

        if (!engine.process(inputFile, outputFile)) {
            System.err.println("Processing failed!");
            System.exit(1);
        }
        
        System.out.println("Output written to: " + outputFile);
    }

    private static void printUsage() {
        System.out.println("DPI Engine v2.0 (Java Edition)");
        System.out.println("Usage: java -jar dpi-engine.jar <input.pcap> <output.pcap> [options]");
        System.out.println("Options:");
        System.out.println("  --block-ip <ip>");
        System.out.println("  --block-app <app>");
        System.out.println("  --block-domain <domain>");
        System.out.println("  --lbs <n>");
        System.out.println("  --fps <n>");
    }
}
