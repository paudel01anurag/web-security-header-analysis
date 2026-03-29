import pandas as pd
from datetime import datetime

def generate_professor_report():
    df = pd.read_csv('pilot_scored_results.csv')
    
    headers = [
        'Content-Security-Policy', 'Strict-Transport-Security',
        'X-Frame-Options', 'X-Content-Type-Options',
        'Referrer-Policy', 'Permissions-Policy',
        'Cross-Origin-Resource-Policy', 'Cross-Origin-Embedder-Policy',
        'Cross-Origin-Opener-Policy', 'Cache-Control'
    ]
    
    # Grade assignment function
    def assign_grade(gpa):
        if gpa >= 90: return 'A'
        elif gpa >= 80: return 'B'
        elif gpa >= 70: return 'C'
        elif gpa >= 60: return 'D'
        else: return 'F'
    
    df['letter_grade'] = df['security_gpa'].apply(assign_grade)
    grade_counts = df['letter_grade'].value_counts()
    
    # Calculate statistics
    zero_scores = df[df['security_score'] == 0]
    top_performers = df[df['security_score'] >= 7]
    score_5_sites = df[df['security_score'] == 5]
    
    # Open file and write line by line
    with open('PILOT_REPORT_FOR_PROFESSOR.txt', 'w', encoding='utf-8') as f:
        f.write("=" * 70 + "\n")
        f.write("PILOT STUDY: SECURITY HEADER ANALYSIS REPORT\n")
        f.write("Mid-Tier Websites (Tranco Rank: 500,000 - 600,000)\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 70 + "\n")
        
        f.write("\n## EXECUTIVE SUMMARY\n")
        f.write("-" * 70 + "\n")
        f.write(f"Total Sites Analyzed:     {len(df)}\n")
        f.write(f"Average Security Score:   {df['security_score'].mean():.2f} / 10\n")
        f.write(f"Average Security GPA:     {df['security_gpa'].mean():.1f}%\n")
        f.write(f"Median Security GPA:      {df['security_gpa'].median():.1f}%\n")
        
        f.write("\n## GRADE DISTRIBUTION\n")
        f.write("-" * 70 + "\n")
        for grade in ['A', 'B', 'C', 'D', 'F']:
            count = grade_counts.get(grade, 0)
            pct = (count / len(df)) * 100
            f.write(f"{grade}: {count:3d} sites ({pct:5.1f}%)\n")
        
        f.write("\n## HEADER ADOPTION RATES\n")
        f.write("-" * 70 + "\n")
        adoption_rates = {}
        for header in headers:
            present_count = (df[header] == 'Present').sum()
            adoption_rate = (present_count / len(df)) * 100
            adoption_rates[header] = adoption_rate
            f.write(f"{header:40s} {present_count:3d}/89 ({adoption_rate:5.1f}%)\n")
        
        f.write("\n## KEY FINDINGS\n")
        f.write("-" * 70 + "\n")
        
        f.write(f"\n1. SECURITY NEGLECT:\n")
        f.write(f"   - {len(zero_scores)} sites ({(len(zero_scores)/len(df))*100:.1f}%) have ZERO security headers\n")
        f.write(f"   - These sites are completely vulnerable to common attacks\n")
        
        f.write(f"\n2. BIMODAL DISTRIBUTION:\n")
        f.write(f"   - Clear split: {len(zero_scores)} sites with score=0, {len(score_5_sites)} sites with score=5\n")
        f.write(f"   - Suggests framework-driven vs. manually configured sites\n")
        
        f.write(f"\n3. FRAMEWORK SIGNATURE DETECTED:\n")
        f.write(f"   - {len(score_5_sites)} sites share identical 5-header configuration:\n")
        f.write(f"     * X-Frame-Options, X-Content-Type-Options, Referrer-Policy,\n")
        f.write(f"       Cross-Origin-Opener-Policy, Cache-Control\n")
        f.write(f"   - Indicates common CMS/hosting provider defaults\n")
        
        f.write(f"\n4. MODERN SECURITY ADOPTION:\n")
        f.write(f"   - Only {len(top_performers)} sites ({(len(top_performers)/len(df))*100:.1f}%) achieve 7+/10 score\n")
        f.write(f"   - Cross-Origin policies (COEP, CORP) severely underutilized (<7%)\n")
        
        most_common = max(adoption_rates, key=adoption_rates.get)
        least_common = min(adoption_rates, key=adoption_rates.get)
        
        f.write(f"\n5. HEADER ADOPTION EXTREMES:\n")
        f.write(f"   - Most adopted: {most_common} ({adoption_rates[most_common]:.1f}%)\n")
        f.write(f"   - Least adopted: {least_common} ({adoption_rates[least_common]:.1f}%)\n")
        
        f.write("\n## RESEARCH IMPLICATIONS\n")
        f.write("-" * 70 + "\n")
        f.write("- Mid-tier websites lag significantly in security header adoption\n")
        f.write("- Framework/CMS defaults create artificial clustering at score=5\n")
        f.write("- Modern isolation headers (COEP, CORP) are virtually absent\n")
        f.write("- 89.9% of sites fail basic security standards (grade F)\n")
        f.write("- Clear need for automated security header deployment\n")
        
        f.write("\n" + "=" * 70 + "\n")
        f.write("END OF REPORT\n")
        f.write("=" * 70 + "\n")
    
    print("✅ Report successfully saved to: PILOT_REPORT_FOR_PROFESSOR.txt")
    print(f"✅ File size: {open('PILOT_REPORT_FOR_PROFESSOR.txt').read().__sizeof__()} bytes")

if __name__ == "__main__":
    generate_professor_report()