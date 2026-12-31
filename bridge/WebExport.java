// GhidraScript: analyzeHeadless -postScript WebExport.java <output-json>
// @category BrowserLab
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;
import java.util.*;
import com.google.gson.GsonBuilder;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.listing.*;
import ghidra.program.model.block.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.MemoryBlock;

public class WebExport extends GhidraScript {
    private static final int FUNCTIONS=50, ROWS=256, INSTRUCTIONS=120, TEXT=28000;
    private Map<String,Object> row(Object... values) {
        Map<String,Object> m=new LinkedHashMap<>();
        for(int i=0;i<values.length;i+=2)m.put((String)values[i],values[i+1]);
        return m;
    }
    private List<Map<String,Object>> links(Set<Function> functions) {
        List<Map<String,Object>> out=new ArrayList<>();
        List<Function> ordered=new ArrayList<>(functions);
        ordered.sort(Comparator.comparing(Function::getEntryPoint));
        for(Function f:ordered){if(out.size()>=ROWS)break;out.add(row("name",f.getName(),"entry",f.getEntryPoint().toString()));}
        return out;
    }
    @Override public void run() throws Exception {
        String[] args=getScriptArgs();
        if(args==null||args.length!=1)throw new IllegalArgumentException("WebExport requires an output JSON file path");
        Map<String,Object> output=row("schema","browser-lab-ghidra-v1","engine","Real Ghidra",
            "ghidraVersion",Application.getApplicationVersion(),"program",currentProgram.getName(),
            "language",currentProgram.getLanguage().getLanguageID().getIdAsString(),
            "imageBase",currentProgram.getImageBase().toString(),
            "limits",row("functions",FUNCTIONS,"rowsPerFunction",ROWS,"instructionsPerFunction",INSTRUCTIONS,
                "decompiledCharacters",TEXT,"symbols",512,"memoryRegions",512,"decompileSecondsPerFunction",5));
        List<Map<String,Object>> symbols=new ArrayList<>(),memory=new ArrayList<>(),functions=new ArrayList<>();
        output.put("symbols",symbols);output.put("memory",memory);output.put("functions",functions);
        SymbolIterator si=currentProgram.getSymbolTable().getAllSymbols(true);
        while(si.hasNext()&&symbols.size()<512){monitor.checkCancelled();Symbol s=si.next();symbols.add(row("name",s.getName(),"address",s.getAddress().toString(),"type",s.getSymbolType().toString(),"namespace",s.getParentNamespace().getName(true)));}
        output.put("symbolsTruncated",si.hasNext());
        MemoryBlock[] regions=currentProgram.getMemory().getBlocks();
        for(MemoryBlock b:regions){if(memory.size()>=512)break;memory.add(row("name",b.getName(),"start",b.getStart().toString(),"end",b.getEnd().toString(),"size",b.getSize(),"read",b.isRead(),"write",b.isWrite(),"execute",b.isExecute(),"initialized",b.isInitialized()));}
        output.put("memoryTruncated",regions.length>512);
        DecompInterface decompiler=new DecompInterface();
        if(!decompiler.openProgram(currentProgram))throw new IllegalStateException("Ghidra decompiler could not open the program");
        try {
            FunctionIterator it=currentProgram.getFunctionManager().getFunctions(true);
            BasicBlockModel model=new BasicBlockModel(currentProgram);
            while(it.hasNext()&&functions.size()<FUNCTIONS){
                monitor.checkCancelled();Function fn=it.next();if(fn.isExternal())continue;
                Map<String,Object> f=row("name",fn.getName(),"entry",fn.getEntryPoint().toString(),
                    "signature",fn.getPrototypeString(true,false),"returnType",fn.getReturnType().getDisplayName(),
                    "callingConvention",fn.getCallingConventionName());
                boolean truncated=false;
                Set<Function> callers=fn.getCallingFunctions(monitor),callees=fn.getCalledFunctions(monitor);
                f.put("callers",links(callers));f.put("callees",links(callees));truncated|=callers.size()>ROWS||callees.size()>ROWS;
                List<Map<String,Object>> variables=new ArrayList<>();
                for(Variable v:fn.getAllVariables()){if(variables.size()>=ROWS){truncated=true;break;}variables.add(row("name",v.getName(),"dataType",v.getDataType().getDisplayName(),"storage",v.getVariableStorage().toString(),"kind",v instanceof Parameter?"parameter":"local"));}
                f.put("variables",variables);
                List<Map<String,Object>> refs=new ArrayList<>();
                ReferenceIterator ri=currentProgram.getReferenceManager().getReferencesTo(fn.getEntryPoint());
                while(ri.hasNext()&&refs.size()<ROWS){Reference r=ri.next();refs.add(row("from",r.getFromAddress().toString(),"to",r.getToAddress().toString(),"type",r.getReferenceType().toString()));}
                truncated|=ri.hasNext();f.put("references",refs);
                List<Map<String,Object>> blocks=new ArrayList<>();
                CodeBlockIterator bi=model.getCodeBlocksContaining(fn.getBody(),monitor);
                while(bi.hasNext()&&blocks.size()<ROWS){monitor.checkCancelled();CodeBlock b=bi.next();List<String> dest=new ArrayList<>();CodeBlockReferenceIterator di=b.getDestinations(monitor);while(di.hasNext()&&dest.size()<ROWS)dest.add(di.next().getDestinationAddress().toString());truncated|=di.hasNext();blocks.add(row("start",b.getFirstStartAddress().toString(),"end",b.getMaxAddress().toString(),"flowType",b.getFlowType().toString(),"destinations",dest));}
                truncated|=bi.hasNext();f.put("blocks",blocks);
                List<Map<String,Object>> insns=new ArrayList<>();
                InstructionIterator code=currentProgram.getListing().getInstructions(fn.getBody(),true);
                while(code.hasNext()&&insns.size()<INSTRUCTIONS){Instruction ins=code.next();byte[] raw=ins.getBytes();StringBuilder hex=new StringBuilder();for(int n=0;n<Math.min(raw.length,16);n++){if(n>0)hex.append(' ');hex.append(String.format("%02x",raw[n]&255));}insns.add(row("address",ins.getAddress().toString(),"text",ins.toString(),"bytes",hex.toString()));}
                truncated|=code.hasNext();f.put("instructions",insns);
                String text="",status="No decompiler output";
                try{DecompileResults result=decompiler.decompileFunction(fn,5,monitor);if(result!=null&&result.decompileCompleted()&&result.getDecompiledFunction()!=null){text=result.getDecompiledFunction().getC();status="complete";}else if(result!=null)status=result.getErrorMessage();}
                catch(Exception ex){status="Decompilation failed: "+ex.getClass().getSimpleName();}
                f.put("decompiled",text.length()>TEXT?text.substring(0,TEXT):text);f.put("decompileStatus",status);
                f.put("decompiledTruncated",text.length()>TEXT);f.put("truncated",truncated);functions.add(f);
            }
            output.put("functionsTruncated",it.hasNext());
        } finally{decompiler.dispose();}
        Files.write(Paths.get(args[0]),new GsonBuilder().disableHtmlEscaping().create().toJson(output).getBytes(StandardCharsets.UTF_8));
        println("Browser Lab: exported "+functions.size()+" functions with references, blocks, variables, symbols and memory");
    }
}
