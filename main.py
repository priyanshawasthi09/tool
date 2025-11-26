"""
Main Entry Point for CyberIntel Aggregator
"""
import argparse
import sys
from pipeline import CyberIntelPipeline


def main():
    parser = argparse.ArgumentParser(
        description='CyberIntel Aggregator - Vulnerability Intelligence Pipeline'
    )
    
    parser.add_argument(
        '--input-dir',
        required=True,
        help='Directory containing scanner output files'
    )
    
    parser.add_argument(
        '--output',
        default='report.json',
        help='Output report path (default: report.json)'
    )
    
    parser.add_argument(
        '--config',
        default='config.yaml',
        help='Configuration file path (default: config.yaml)'
    )
    
    parser.add_argument(
        '--format',
        choices=['json', 'html', 'both'],
        default='json',
        help='Output format (default: json)'
    )
    
    args = parser.parse_args()
    
    try:
        # Initialize pipeline
        pipeline = CyberIntelPipeline(config_path=args.config)
        
        # Run pipeline
        report = pipeline.run(
            input_dir=args.input_dir,
            output_path=args.output
        )
        
        # Generate additional formats if requested
        if args.format in ['html', 'both']:
            html_path = args.output.replace('.json', '.html')
            pipeline.report_generator.export_html(report, html_path)
            print(f"\nHTML report: {html_path}")
        
        print("\n✓ Pipeline completed successfully!")
        return 0
        
    except Exception as e:
        print(f"\n✗ Pipeline failed: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
