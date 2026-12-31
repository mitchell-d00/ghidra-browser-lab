// GhidraScript: WebApplyAnnotations.java <proposal.json> <receipt.json> [--apply]
// Dry-run by default. Run only against a project copy after reviewing the proposal.
// @category BrowserLab
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import com.google.gson.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class WebApplyAnnotations extends GhidraScript {
    private String nullable(JsonObject o,String key,int max) {
        if(!o.has(key))throw new IllegalArgumentException("Missing field: "+key);
        JsonElement v=o.get(key);if(v.isJsonNull())return null;
        if(!v.isJsonPrimitive()||!v.getAsJsonPrimitive().isString())throw new IllegalArgumentException("Expected text: "+key);
        String s=v.getAsString();if(s.length()>max)throw new IllegalArgumentException("Text exceeds bound: "+key);return s;
    }
    private String text(JsonObject o,String key,int max){String s=nullable(o,key,max);if(s==null)throw new IllegalArgumentException("Null field: "+key);return s;}
    private String bytes(Address a) throws Exception {
        Instruction ins=currentProgram.getListing().getInstructionAt(a);
        if(ins==null||ins.getLength()>32)throw new IllegalArgumentException("Target is not a supported instruction start");
        StringBuilder out=new StringBuilder();for(byte b:ins.getBytes()){if(out.length()>0)out.append(' ');out.append(String.format("%02x",b&255));}return out.toString();
    }
    private String current(Address a,String field){
        if(field.equals("name")){Function f=currentProgram.getFunctionManager().getFunctionAt(a);if(f==null)throw new IllegalArgumentException("Rename target is not a function entry");return f.getName();}
        if(field.equals("poi")){Bookmark b=currentProgram.getBookmarkManager().getBookmark(a,BookmarkType.NOTE,"Browser Lab");return b==null?null:b.getComment();}
        return currentProgram.getListing().getComment(field.equals("eol")?CodeUnit.EOL_COMMENT:CodeUnit.PLATE_COMMENT,a);
    }
    private void write(Address a,String field,String value) throws Exception {
        if(field.equals("name")){currentProgram.getFunctionManager().getFunctionAt(a).setName(value,SourceType.USER_DEFINED);return;}
        if(field.equals("poi")){BookmarkManager bm=currentProgram.getBookmarkManager();Bookmark b=bm.getBookmark(a,BookmarkType.NOTE,"Browser Lab");if(value==null){if(b!=null)bm.removeBookmark(b);}else bm.setBookmark(a,BookmarkType.NOTE,"Browser Lab",value);return;}
        currentProgram.getListing().setComment(a,field.equals("eol")?CodeUnit.EOL_COMMENT:CodeUnit.PLATE_COMMENT,value);
    }
    @Override public void run() throws Exception {
        String[] args=getScriptArgs();
        if(args==null||args.length<2||args.length>3||(args.length==3&&!args[2].equals("--apply")))throw new IllegalArgumentException("Expected proposal.json receipt.json [--apply]");
        Map<String,Object> receipt=new LinkedHashMap<>();receipt.put("schema","browser-lab-ghidra-edit-receipt-v1");receipt.put("engine","Real Ghidra");receipt.put("applied",false);
        try{
            Path source=Paths.get(args[0]);if(Files.size(source)>1024*1024)throw new IllegalArgumentException("Proposal exceeds 1 MiB");
            JsonObject packet=JsonParser.parseString(Files.readString(source,StandardCharsets.UTF_8)).getAsJsonObject();
            if(!text(packet,"schema",80).equals("browser-lab-ghidra-edits-v1"))throw new IllegalArgumentException("Wrong proposal schema");
            String hash=text(packet,"inputSha256",64),basis=text(packet,"basisReportSha256",64);
            if(!hash.matches("[0-9a-f]{64}")||!basis.matches("[0-9a-f]{64}")||!hash.equalsIgnoreCase(currentProgram.getExecutableSHA256()))throw new IllegalArgumentException("Original executable SHA-256 mismatch");
            JsonObject program=packet.getAsJsonObject("program");
            if(program==null||!text(program,"language",200).equals(currentProgram.getLanguage().getLanguageID().getIdAsString())||!text(program,"imageBase",16).equals(currentProgram.getImageBase().toString()))throw new IllegalArgumentException("Program language or image base mismatch");
            receipt.put("inputSha256",hash);receipt.put("basisReportSha256",basis);
            JsonArray edits=packet.getAsJsonArray("edits");if(edits==null||edits.size()>500)throw new IllegalArgumentException("Edit limit exceeded");
            Set<String> keys=new HashSet<>(),newNames=new HashSet<>();List<Address> addresses=new ArrayList<>();List<String> fields=new ArrayList<>(),values=new ArrayList<>();
            for(JsonElement item:edits){
                monitor.checkCancelled();JsonObject e=item.getAsJsonObject();String address=text(e,"address",16),field=text(e,"field",10);
                if(!address.matches("[0-9a-fA-F]{1,16}")||!Arrays.asList("name","eol","plate","poi").contains(field)||!keys.add(address.toLowerCase()+":"+field))throw new IllegalArgumentException("Invalid or duplicate edit");
                Address a=currentProgram.getAddressFactory().getAddress(address);if(a==null||!currentProgram.getMemory().contains(a))throw new IllegalArgumentException("Unmapped target");
                String expected=nullable(e,"expected",field.equals("name")?1024:2000),value=nullable(e,"value",field.equals("name")?100:2000);
                if(!bytes(a).equals(text(e,"expectedBytes",95))||!Objects.equals(current(a,field),expected))throw new IllegalArgumentException("Stale bytes or expected value at "+address+" / "+field);
                if(field.equals("name")){
                    if(value==null||!value.matches("[A-Za-z_][A-Za-z0-9_]{0,99}")||!newNames.add(value))throw new IllegalArgumentException("Invalid or duplicate proposed function name");
                    Function f=currentProgram.getFunctionManager().getFunctionAt(a);
                    for(Symbol s:currentProgram.getSymbolTable().getSymbols(value,f.getParentNamespace()))if(!s.getAddress().equals(a))throw new IllegalArgumentException("Name already exists in target namespace");
                }
                addresses.add(a);fields.add(field);values.add(value);
            }
            receipt.put("validatedEdits",edits.size());
            if(args.length==3){
                int transaction=currentProgram.startTransaction("Browser Lab reviewed annotations");boolean committed=false;
                try{for(int i=0;i<addresses.size();i++){monitor.checkCancelled();write(addresses.get(i),fields.get(i),values.get(i));}committed=true;}
                finally{currentProgram.endTransaction(transaction,committed);}
                receipt.put("applied",true);receipt.put("status","APPLIED");
            }else receipt.put("status","DRY_RUN");
        }catch(Exception ex){receipt.put("status","REJECTED");receipt.put("reason",ex.getClass().getSimpleName()+": "+ex.getMessage());}
        Files.writeString(Paths.get(args[1]),new GsonBuilder().serializeNulls().disableHtmlEscaping().create().toJson(receipt),StandardCharsets.UTF_8);
        println("Browser Lab annotation exchange: "+receipt.get("status"));
    }
}
