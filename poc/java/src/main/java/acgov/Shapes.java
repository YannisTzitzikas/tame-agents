package acgov;

import org.apache.jena.graph.Graph;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.ModelFactory;
import org.apache.jena.shacl.ShaclValidator;
import org.apache.jena.shacl.ValidationReport;

import java.util.List;
import java.util.TreeSet;

/**
 * SHACL validation of contracts against {@code ontology/aco-shapes.ttl} (structure layer, paper Section 4.1;
 * Python: {@code acgov.shapes}). A contract is validated together with the ontology, so that vocabulary terms
 * are checked with {@code sh:class}. Design-time only: the run-time monitor does not depend on it.
 */
public final class Shapes {
    private Shapes() {}

    public record Result(boolean conforms, List<String> messages) {}

    public static Result validateContract(String turtle) {
        Model data = ModelFactory.createDefaultModel();
        data.add(Ontology.parseTurtle(Ontology.resourceText("ontology/aco.ttl")));
        data.add(Ontology.parseTurtle(Ontology.resourceText("ontology/directory.ttl")));   // principals, places
        data.add(Ontology.parseTurtle(turtle));
        Graph shapes = Ontology.parseTurtle(Ontology.resourceText("ontology/aco-shapes.ttl")).getGraph();
        ValidationReport report = ShaclValidator.get().validate(shapes, data.getGraph());
        TreeSet<String> msgs = new TreeSet<>();
        report.getEntries().forEach(e -> msgs.add(e.message()));
        return new Result(report.conforms(), List.copyOf(msgs));
    }
}
