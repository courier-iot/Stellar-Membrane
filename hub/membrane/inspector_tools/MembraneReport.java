// Stellar Membrane - Ghidra headless post-script.
// Writes imports, defined strings and basic program info as JSON to the path given as the
// first script argument. Read-only: it never modifies or runs the analysed program.
//@category StellarMembrane

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;

public class MembraneReport extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String out = args.length > 0 ? args[0] : "membrane_report.json";
        StringBuilder sb = new StringBuilder();

        sb.append("{\"imports\":[");
        SymbolIterator it = currentProgram.getSymbolTable().getExternalSymbols();
        int n = 0;
        boolean first = true;
        while (it.hasNext() && n < 8000 && !monitor.isCancelled()) {
            Symbol s = it.next();
            String ns = s.getParentNamespace() != null ? s.getParentNamespace().getName() : "";
            if (!first) sb.append(',');
            first = false;
            sb.append(q(ns + "::" + s.getName()));
            n++;
        }

        sb.append("],\"strings\":[");
        DataIterator di = currentProgram.getListing().getDefinedData(true);
        n = 0;
        first = true;
        while (di.hasNext() && n < 20000 && !monitor.isCancelled()) {
            Data d = di.next();
            if (!d.hasStringValue()) continue;
            Object v = d.getValue();
            if (v == null) continue;
            String s = v.toString();
            if (s.length() < 5 || s.length() > 600) continue;
            if (!first) sb.append(',');
            first = false;
            sb.append(q(s));
            n++;
        }

        sb.append("],\"functions\":").append(currentProgram.getFunctionManager().getFunctionCount());
        sb.append(",\"format\":").append(q(String.valueOf(currentProgram.getExecutableFormat())));
        sb.append(",\"language\":").append(q(String.valueOf(currentProgram.getLanguageID())));
        sb.append(",\"compiler\":").append(q(String.valueOf(currentProgram.getCompiler())));
        sb.append("}");

        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), "UTF-8")) {
            w.write(sb.toString());
        }
        println("Membrane report written to " + out);
    }

    private static String q(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20 || (c >= 0xD800 && c <= 0xDFFF)) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.append('"').toString();
    }
}
